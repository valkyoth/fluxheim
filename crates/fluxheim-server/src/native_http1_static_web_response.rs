use std::fs::File;
use std::io::{self, Read, Seek};
#[cfg(unix)]
use std::path::Component;
use std::path::Path;
use std::time::{Duration, Instant};

use fluxheim_cache::{request_cache_bypass_reason, request_cache_revalidation_requested};
use fluxheim_web::{
    DirectoryListing, SafeRelativePath, StaticResponseBody, StaticResponseConditions,
    StaticResponseFile, plan_static_response, render_directory_listing,
};

use crate::native_http1_cache::with_native_cache_status;
use crate::{NativeHttp1Request, NativeHttp1Response};

use super::{MAX_NATIVE_STATIC_BODY_BYTES, NativeHttp1StaticWeb, NativeStaticFile};

impl NativeHttp1StaticWeb {
    pub(super) fn file_response(
        &self,
        request: &NativeHttp1Request,
        file: &NativeStaticFile,
    ) -> NativeHttp1Response {
        with_static_conditions(request, |conditions| {
            self.file_response_with_status(request, file, conditions, None)
        })
        .unwrap_or_else(|| {
            NativeHttp1Response::new(500, "Internal Server Error", b"internal error\n")
                .close_connection()
        })
    }

    pub(super) fn cached_file_response(
        &self,
        request: &NativeHttp1Request,
        file: &NativeStaticFile,
    ) -> NativeHttp1Response {
        let Some(cache) = &self.cache else {
            return self.file_response(request, file);
        };
        // The memory tier stores whole, unconditional GET responses only.
        // Admission and lookup must agree with the body's reservation plan.
        if request.method != "GET"
            || [
                "if-match",
                "if-unmodified-since",
                "if-none-match",
                "if-modified-since",
                "range",
                "if-range",
            ]
            .iter()
            .any(|field| request_header(request, field).is_some())
        {
            return with_native_cache_status(
                self.file_response(request, file),
                &cache.config,
                "BYPASS",
                Some("static-ineligible"),
                None,
            );
        }
        let Some(key) = cache.static_key(request, file) else {
            return with_native_cache_status(
                self.file_response(request, file),
                &cache.config,
                "BYPASS",
                Some("static-ineligible"),
                None,
            );
        };
        if let Some(reason) = request_cache_bypass_reason(request, &cache.config) {
            return with_native_cache_status(
                self.file_response(request, file),
                &cache.config,
                "BYPASS",
                Some(reason),
                None,
            );
        }
        let revalidate = request_cache_revalidation_requested(request, &cache.config);
        let cached = if revalidate {
            None
        } else {
            #[cfg(feature = "otel-otlp")]
            let started = std::time::Instant::now();
            let hit = cache.get(&key);
            #[cfg(feature = "otel-otlp")]
            crate::native_request_telemetry::fields::lookup(started.elapsed());
            hit
        };
        if let Some(hit) = cached {
            if file.check_unchanged().is_err() {
                return NativeHttp1Response::new(500, "Internal Server Error", b"internal error\n")
                    .close_connection();
            }
            return with_native_cache_status(
                hit.to_response(),
                &cache.config,
                "HIT",
                None,
                Some(hit.age_secs()),
            );
        }

        let response = self.file_response(request, file);
        let cache_status = if revalidate { "REVALIDATED" } else { "MISS" };
        match cache.store(&key, &response) {
            Ok(()) => with_native_cache_status(response, &cache.config, cache_status, None, None),
            Err(reason) => {
                with_native_cache_status(response, &cache.config, "BYPASS", Some(reason), None)
            }
        }
    }

    pub(super) fn file_response_with_status(
        &self,
        request: &NativeHttp1Request,
        file: &NativeStaticFile,
        conditions: StaticResponseConditions<'_>,
        status_override: Option<u16>,
    ) -> Option<NativeHttp1Response> {
        let plan = plan_static_response(
            StaticResponseFile {
                len: file.len,
                modified: file.modified,
            },
            &request.method,
            conditions,
        );
        if plan.response_body_bytes > MAX_NATIVE_STATIC_BODY_BYTES {
            return Some(
                NativeHttp1Response::new(413, "Payload Too Large", b"static response too large\n")
                    .close_connection(),
            );
        }

        let body = match read_static_body(file, plan.body) {
            Ok(body) => body,
            Err(error) => {
                log::warn!(target: "fluxheim::native_http1", "static file read failed: {error}");
                return None;
            }
        };

        let status = status_override.unwrap_or(plan.status);
        let mut response = NativeHttp1Response::new(status, static_reason(status), body)
            .with_header("content-type", file.mime)
            .with_header("cache-control", self.cache_control.clone())
            .with_header("etag", plan.etag)
            .with_header("accept-ranges", "bytes");
        if let Some(content_length) = plan.content_length {
            response = response.with_content_length(content_length);
        }
        if let Some(expires) = &self.expires {
            response = response.with_header("expires", expires.clone());
        }
        if let Some(modified) = file.modified
            && modified
                .duration_since(std::time::UNIX_EPOCH)
                .is_ok_and(|d| d.as_secs() <= 253_402_300_799)
        {
            response = response.with_header("last-modified", httpdate::fmt_http_date(modified));
        }
        if let Some(content_range) = plan.content_range {
            response = response.with_header("content-range", content_range);
        }
        Some(response)
    }
}

pub(super) fn with_static_conditions<T>(
    request: &NativeHttp1Request,
    plan: impl FnOnce(StaticResponseConditions<'_>) -> T,
) -> T {
    let list = |name| {
        let mut values = header_values(request, name);
        let mut joined = std::borrow::Cow::Borrowed(values.next()?);
        for value in values {
            joined.to_mut().push(',');
            joined.to_mut().push_str(value);
        }
        Some(joined)
    };
    let single = |name| {
        let mut values = header_values(request, name);
        let first = values.next()?;
        values.next().is_none().then_some(first)
    };
    let if_match = list("if-match");
    let if_none_match = list("if-none-match");
    let mut if_range = header_values(request, "if-range");
    let first = if_range.next();
    plan(StaticResponseConditions {
        if_match: if_match.as_deref(),
        if_unmodified_since: single("if-unmodified-since"),
        if_none_match: if_none_match.as_deref(),
        if_modified_since: single("if-modified-since"),
        range: single("range").filter(|_| if_range.next().is_none()),
        if_range: first,
        ..Default::default()
    })
}

fn header_values<'a>(
    request: &'a NativeHttp1Request,
    name: &'static str,
) -> impl Iterator<Item = &'a str> {
    request
        .headers
        .iter()
        .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

pub(super) fn request_header<'a>(request: &'a NativeHttp1Request, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find_map(|(header_name, value)| header_name.eq_ignore_ascii_case(name).then_some(value))
        .map(String::as_str)
}

fn read_static_body(file: &NativeStaticFile, body: StaticResponseBody) -> io::Result<Vec<u8>> {
    file.check_unchanged()?;
    let (offset, len) = match body {
        StaticResponseBody::None => return Ok(Vec::new()),
        StaticResponseBody::Full => (0, file.len),
        StaticResponseBody::Range { start, len } => (start, len),
    };
    let len = usize::try_from(len).map_err(|_| io::ErrorKind::InvalidData)?;
    let mut buffer = vec![0; len];
    let mut reader = &file.handle;
    reader.seek(io::SeekFrom::Start(offset))?;
    reader.read_exact(&mut buffer)?;
    file.check_unchanged()?;
    Ok(buffer)
}

pub(super) fn open_static_body_file(root: &Path, path: &Path) -> io::Result<File> {
    let Some(relative) = SafeRelativePath::from_rooted(root, path) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "static body path escaped web root",
        ));
    };
    if path != root.join(relative.as_path()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "static body path contains a symlink",
        ));
    }
    let canonical = path.canonicalize()?;
    if !canonical.starts_with(root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "static body path escaped web root",
        ));
    }
    let opened = open_static_body_file_at_root(root, &relative.as_path())?;
    let metadata = opened.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "static body path is not a regular file",
        ));
    }
    Ok(opened)
}

#[cfg(unix)]
fn open_static_body_file_at_root(root: &Path, relative_path: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let nofollow_directory_flags = flags | OFlags::DIRECTORY;
    let file_flags = flags | OFlags::NONBLOCK | OFlags::NOCTTY;
    let mut directory = rustix::fs::open("/", nofollow_directory_flags, Mode::empty())?;
    let mut ancestors = root.components();
    if ancestors.next() != Some(Component::RootDir) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut components = ancestors.chain(relative_path.components()).peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "static body path is not relative",
            ));
        };
        let name = Path::new(name);
        if components.peek().is_some() {
            directory = rustix::fs::openat(
                &directory,
                name,
                nofollow_directory_flags,
                rustix::fs::Mode::empty(),
            )
            .map_err(io::Error::from)?;
        } else {
            let file = rustix::fs::openat(&directory, name, file_flags, rustix::fs::Mode::empty())
                .map_err(io::Error::from)?;
            return Ok(File::from(file));
        }
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "static body path is empty",
    ))
}

#[cfg(windows)]
fn open_static_body_file_at_root(root: &Path, relative_path: &Path) -> io::Result<File> {
    fluxheim_windows_security::open_regular_file_beneath(root, relative_path)
}

pub(super) fn directory_listing_response(
    request: &NativeHttp1Request,
    listing: &DirectoryListing,
) -> NativeHttp1Response {
    let body = render_directory_listing(listing);
    let content_length = body.len() as u64;
    let body = if request.method == "HEAD" {
        Vec::new()
    } else {
        body.into_bytes()
    };
    NativeHttp1Response::new(200, "OK", body)
        .with_content_length(content_length)
        .with_header("content-type", "text/html; charset=utf-8")
        .with_header("cache-control", "private, no-store")
}

pub(super) fn native_static_cache_expires_at(now: Instant, ttl: Duration) -> Option<Instant> {
    now.checked_add(ttl)
}

pub(super) fn static_web_method_allowed(method: &str) -> bool {
    matches!(method, "GET" | "HEAD")
}

fn static_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        206 => "Partial Content",
        304 => "Not Modified",
        412 => "Precondition Failed",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        416 => "Range Not Satisfiable",
        _ => "OK",
    }
}

#[cfg(test)]
#[path = "native_http1_static_web_response_tests.rs"]
mod tests;
