use std::io;
use std::path::{Path, PathBuf};

use fluxheim_web::{DirectoryEntry, SafeRelativePath};
use percent_encoding::percent_decode_str;

use super::{
    MAX_DIRECTORY_LISTING_ENTRIES, NativeHttp1StaticWeb, NativeStaticFile, NativeStaticResolve,
};

// PHP-FPM needs a checked script path, not read access to the script contents.
pub(super) struct StaticPath {
    pub(super) path: PathBuf,
    directory_index: bool,
}

impl NativeHttp1StaticWeb {
    pub(super) fn resolve(&self, request_path: &str) -> io::Result<NativeStaticResolve> {
        Ok(match self.resolve_path(request_path)? {
            NativeStaticResolve::Found(file) => NativeStaticResolve::Found(self.open_static(file)?),
            NativeStaticResolve::DirectoryListing(listing) => {
                NativeStaticResolve::DirectoryListing(listing)
            }
            NativeStaticResolve::Forbidden => NativeStaticResolve::Forbidden,
            NativeStaticResolve::NotFound => NativeStaticResolve::NotFound,
        })
    }

    pub(super) fn resolve_path(
        &self,
        request_path: &str,
    ) -> io::Result<NativeStaticResolve<StaticPath>> {
        let Some(relative_path) = self.relative_request_path(request_path)? else {
            return Ok(NativeStaticResolve::Forbidden);
        };
        self.resolve_relative_candidate(&relative_path)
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
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(NativeStaticResolve::NotFound);
            }
            Err(error) => return Err(error),
        };

        if !canonical.starts_with(&self.root) || canonical != candidate {
            return Ok(NativeStaticResolve::NotFound);
        }

        let metadata = match canonical.metadata() {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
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
            if self.directory_listing.enabled {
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
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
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

    fn open_static(&self, file: StaticPath) -> io::Result<NativeStaticFile> {
        let handle = super::response::open_static_body_file(&self.root, &file.path)?;
        let metadata = handle.metadata()?;
        #[cfg(windows)]
        let identity = fluxheim_windows_security::file_identity(&handle)?;
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            (metadata.dev(), metadata.ino())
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

        let mut entries = Vec::new();
        for entry in std::fs::read_dir(directory)?.take(MAX_DIRECTORY_LISTING_ENTRIES + 1) {
            let entry = entry?;
            if entries.len() >= MAX_DIRECTORY_LISTING_ENTRIES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "directory listing entry limit exceeded",
                ));
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if self.deny_dotfiles && name.starts_with('.') {
                continue;
            }
            let file_type = entry.file_type()?;
            if file_type.is_symlink() || (!file_type.is_file() && !file_type.is_dir()) {
                continue;
            }
            let metadata = entry.metadata()?;
            entries.push(DirectoryEntry {
                name: name.to_owned(),
                is_dir: file_type.is_dir(),
                size: file_type
                    .is_file()
                    .then_some(metadata.len())
                    .filter(|_| self.directory_listing.exact_size),
                modified: metadata.modified().ok(),
            });
        }
        entries.sort_by(|left, right| {
            right
                .is_dir
                .cmp(&left.is_dir)
                .then_with(|| left.name.cmp(&right.name))
        });
        Ok(NativeStaticResolve::DirectoryListing(
            fluxheim_web::DirectoryListing {
                path: String::new(),
                entries,
                local_time: self.directory_listing.local_time,
            },
        ))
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
            listing.path = display.into_owned();
        }
        None
    }
}
