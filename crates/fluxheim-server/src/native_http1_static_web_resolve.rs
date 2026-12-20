use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use fluxheim_web::SafeRelativePath;
use percent_encoding::percent_decode_str;

use super::{NativeHttp1StaticWeb, NativeStaticFile, NativeStaticResolve};

fn is_missing_path(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::InvalidFilename
    )
}

// Access failures must not fall through to a front controller as path misses.
fn access_failure<T>(error: io::Error) -> io::Result<NativeStaticResolve<T>> {
    // ErrorKind::FilesystemLoop is not stable on the supported toolchain.
    #[cfg(unix)]
    let link_loop = rustix::io::Errno::from_io_error(&error) == Some(rustix::io::Errno::LOOP);
    #[cfg(windows)]
    let link_loop = error.raw_os_error()
        == Some(windows_sys::Win32::Foundation::ERROR_CANT_RESOLVE_FILENAME as i32);
    if error.kind() != io::ErrorKind::PermissionDenied && !link_loop {
        return Err(error);
    }
    static LAST_WARNING: Mutex<Option<Instant>> = Mutex::new(None);
    if crate::native_http1::warning_due(&LAST_WARNING, Instant::now()) {
        log::warn!(target: "fluxheim::native_http1", "static web access denied: {}", error.kind());
    }
    Ok(NativeStaticResolve::Forbidden)
}

// PHP-FPM needs a checked script path, not read access to the script contents.
pub(super) struct StaticPath {
    pub(super) path: PathBuf,
    pub(super) directory_index: bool,
}

impl NativeHttp1StaticWeb {
    pub(super) fn resolve(&self, request_path: &str) -> io::Result<NativeStaticResolve> {
        Ok(match self.resolve_path(request_path)? {
            NativeStaticResolve::Found(file) => {
                if !file
                    .path
                    .strip_prefix(&self.root)
                    .is_ok_and(|relative| self.publication.allows(relative))
                {
                    return Ok(NativeStaticResolve::Forbidden);
                }
                return self.open_public_file(file).or_else(access_failure);
            }
            NativeStaticResolve::DirectoryListing(listing) => {
                NativeStaticResolve::DirectoryListing(listing)
            }
            NativeStaticResolve::Forbidden => NativeStaticResolve::Forbidden,
            NativeStaticResolve::NotFound => NativeStaticResolve::NotFound,
        })
    }

    fn open_public_file(&self, file: StaticPath) -> io::Result<NativeStaticResolve> {
        let opened = self.open_static(file)?;
        if self.publication.restricted() && !opened.single_link()? {
            return Ok(NativeStaticResolve::Forbidden);
        }
        Ok(NativeStaticResolve::Found(opened))
    }

    pub(super) fn resolve_path(
        &self,
        request_path: &str,
    ) -> io::Result<NativeStaticResolve<StaticPath>> {
        let Some(relative_path) = self.relative_request_path(request_path)? else {
            return Ok(NativeStaticResolve::Forbidden);
        };
        self.resolve_relative_candidate(&relative_path)
            .or_else(access_failure)
    }

    fn relative_request_path(&self, request_path: &str) -> io::Result<Option<SafeRelativePath>> {
        if !request_path.starts_with('/') {
            return Ok(None);
        }

        let decoded = percent_decode_str(request_path)
            .decode_utf8()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        if decoded.contains('\0') {
            return Ok(None);
        }

        let mut relative = SafeRelativePath::default();
        for segment in decoded.split('/') {
            if segment.is_empty() || segment == "." {
                continue;
            }
            if segment == ".."
                || segment.contains('%')
                || segment.contains('\\')
                || (self.deny_dotfiles && segment.starts_with('.'))
            {
                return Ok(None);
            }
            if relative.try_push(segment).is_err() {
                return Ok(None);
            }
        }

        Ok(Some(relative))
    }

    fn resolve_relative_candidate(
        &self,
        relative: &SafeRelativePath,
    ) -> io::Result<NativeStaticResolve<StaticPath>> {
        let candidate = self.root.join(relative.as_path());
        let canonical = match candidate.canonicalize() {
            Ok(path) => path,
            Err(error) if is_missing_path(&error) => {
                return Ok(NativeStaticResolve::NotFound);
            }
            Err(error) => return Err(error),
        };

        if !canonical.starts_with(&self.root) || canonical != candidate {
            return Ok(NativeStaticResolve::NotFound);
        }

        let metadata = match canonical.metadata() {
            Ok(metadata) => metadata,
            Err(error) if is_missing_path(&error) => {
                return Ok(NativeStaticResolve::NotFound);
            }
            Err(error) => return Err(error),
        };

        if metadata.is_dir() {
            for index in &self.index_files {
                if let Some(mut file) = self.static_file(&canonical.join(index))? {
                    file.directory_index = true;
                    return Ok(NativeStaticResolve::Found(file));
                }
            }
            if self.directory_listing.enabled && !self.publication.restricted() {
                return self.directory_listing(&canonical);
            }
            return Ok(NativeStaticResolve::NotFound);
        }

        Ok(match self.static_file(&candidate)? {
            Some(file) => NativeStaticResolve::Found(file),
            None => NativeStaticResolve::NotFound,
        })
    }

    fn static_file(&self, candidate: &Path) -> io::Result<Option<StaticPath>> {
        let Some(relative) = SafeRelativePath::from_rooted(&self.root, candidate) else {
            return Ok(None);
        };
        let expected = self.root.join(relative.as_path());
        let canonical = match candidate.canonicalize() {
            Ok(path) => path,
            Err(error) if is_missing_path(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        if !canonical.starts_with(&self.root) || canonical != expected {
            return Ok(None);
        }

        let metadata = std::fs::symlink_metadata(&canonical)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Ok(None);
        }
        Ok(Some(StaticPath {
            path: canonical,
            directory_index: false,
        }))
    }

    #[cfg(feature = "php-fpm")]
    pub(super) fn resolve_php_download(
        &self,
        path: &str,
        limit: u64,
    ) -> io::Result<NativeStaticFile> {
        // An internal file transfer must never select an index, listing or redirect.
        let NativeStaticResolve::Found(target) = self.resolve_path(path)? else {
            return Err(io::ErrorKind::NotFound.into());
        };
        if target.directory_index {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let file = self.open_static(target)?;
        if !file.single_link()? || file.len > limit.min(super::MAX_NATIVE_STATIC_BODY_BYTES) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(file)
    }

    fn open_static(&self, file: StaticPath) -> io::Result<NativeStaticFile> {
        let handle = super::response::open_static_body_file(&self.root, &file.path)?;
        let metadata = handle.metadata()?;
        #[cfg(windows)]
        let identity = fluxheim_windows_security::file_identity(&handle)?;
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            (metadata.dev(), metadata.ino().into())
        };

        Ok(NativeStaticFile {
            directory_index: file.directory_index,
            handle,
            mime: content_type_for_path(&file.path),
            path: file.path,
            len: metadata.len(),
            modified: metadata.modified().ok(),
            identity,
        })
    }

    fn directory_listing(&self, directory: &Path) -> io::Result<NativeStaticResolve<StaticPath>> {
        let Some(relative) = SafeRelativePath::from_rooted(&self.root, directory) else {
            return Ok(NativeStaticResolve::NotFound);
        };
        if directory != self.root.join(relative.as_path()) {
            return Ok(NativeStaticResolve::NotFound);
        }

        let entries = fluxheim_web::read_directory_entries(
            directory,
            self.deny_dotfiles,
            self.directory_listing.exact_size,
        )?;
        Ok(NativeStaticResolve::DirectoryListing(
            fluxheim_web::DirectoryListing {
                path: String::new(),
                entries,
                local_time: self.directory_listing.local_time,
            },
        ))
    }
}

impl NativeStaticFile {
    fn single_link(&self) -> io::Result<bool> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok(self.handle.metadata()?.nlink() == 1)
        }
        #[cfg(windows)]
        fluxheim_windows_security::regular_file_has_single_link(&self.handle)
    }
}

fn content_type_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "css" => "text/css; charset=utf-8",
        "gif" => "image/gif",
        "html" | "htm" => "text/html; charset=utf-8",
        "ico" => "image/x-icon",
        "jpg" | "jpeg" => "image/jpeg",
        "js" => "application/javascript; charset=utf-8",
        "json" => "application/json",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "txt" => "text/plain; charset=utf-8",
        "wasm" => "application/wasm",
        "webp" => "image/webp",
        _ => "application/octet-stream",
    }
}

impl NativeStaticResolve {
    pub(super) fn prepare_directory_url(
        &mut self,
        request: &crate::NativeHttp1Request,
        public_url: Option<(&str, Option<&str>)>,
    ) -> Option<crate::NativeHttp1Response> {
        let listing = match self {
            Self::Found(file) if file.directory_index => None,
            Self::DirectoryListing(listing) => Some(listing),
            _ => return None,
        };
        let invalid =
            || crate::NativeHttp1Response::new(400, "Bad Request", b"invalid directory URL\n");
        let target;
        let (path, query) = if let Some(url) = public_url {
            url
        } else {
            let Some(url) = crate::native_http1_route_rewrite::request_path_and_query(request)
            else {
                return Some(invalid());
            };
            target = url;
            (target.0.as_str(), target.1.as_deref())
        };
        directory_url_response(path, query, listing)
    }
}

pub(crate) fn directory_url_response(
    path: &str,
    query: Option<&str>,
    listing: Option<&mut fluxheim_web::DirectoryListing>,
) -> Option<crate::NativeHttp1Response> {
    let invalid =
        || crate::NativeHttp1Response::new(400, "Bad Request", b"invalid directory URL\n");
    // Preserve the original wire spelling. Decode only to reject ambiguous
    // separators/dot segments and to display a readable, HTML-escaped title.
    let Ok(display) = percent_decode_str(path).decode_utf8() else {
        return Some(invalid());
    };
    if !path.starts_with('/')
        || display.starts_with("//")
        || display.contains('\\')
        || display.chars().any(char::is_control)
        || display.split('/').any(|part| matches!(part, "." | ".."))
        || [path, query.unwrap_or_default()].iter().any(|value| {
            value
                .bytes()
                .any(|b| !b.is_ascii_graphic() || matches!(b, b'#' | b'\\'))
        })
    {
        return Some(invalid());
    }
    if !path.ends_with('/') {
        let mut location = format!("{path}/");
        if let Some(query) = query {
            location.push('?');
            location.push_str(query);
        }
        return Some(
            crate::NativeHttp1Response::new(308, "Permanent Redirect", b"")
                .with_header("location", location)
                .with_header("cache-control", "private, no-store"),
        );
    }
    if let Some(listing) = listing {
        // Reserve room for two HTML-escaped copies in the bounded page.
        if display.len() > 1024 * 1024 {
            return Some(invalid());
        }
        listing.path = display.into_owned();
    }
    None
}
