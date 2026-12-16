use std::path::Path;

use crate::native_http1_php::{NativePhpOffload, NativePhpResponsePlan};
use crate::{NativeHttp1Request, NativeHttp1Response};

use super::NativePhpFpmRoute;

impl NativePhpFpmRoute {
    pub(super) async fn finish_response(
        &self,
        request: &NativeHttp1Request,
        mut plan: NativePhpResponsePlan,
    ) -> NativeHttp1Response {
        if let Some(target) = plan.offload {
            return self
                .serve_download(request, target, &plan.response)
                .await
                .unwrap_or_else(|| {
                    NativeHttp1Response::new(502, "Bad Gateway", Vec::new())
                        .with_header("cache-control", "private, no-store")
                        .close_connection()
                });
        }
        if let Some(ttl @ 1..) = plan.expiry_hint
            && plan.response.status() == 200
            && matches!(request.method.as_str(), "GET" | "HEAD")
        {
            if plan
                .response
                .headers()
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
                || request
                    .headers
                    .iter()
                    .chain(&request.trailers)
                    .any(|(name, _)| {
                        name.eq_ignore_ascii_case("authorization")
                            || name.eq_ignore_ascii_case("cookie")
                    })
            {
                plan.response.remove_header("cache-control");
                plan.response.remove_header("expires");
                plan.response
                    .push_header("cache-control", "private, no-store");
            } else if !plan.response.headers().iter().any(|(name, _)| {
                name.eq_ignore_ascii_case("cache-control") || name.eq_ignore_ascii_case("expires")
            }) {
                plan.response
                    .push_header("cache-control", format!("max-age={ttl}"));
            }
        }
        plan.response
    }

    async fn serve_download(
        &self,
        request: &NativeHttp1Request,
        target: NativePhpOffload,
        php: &NativeHttp1Response,
    ) -> Option<NativeHttp1Response> {
        let path = self.download_path(target)?;
        let mut response = self
            .files
            .php_download(request, path, self.config.max_response_bytes.as_u64())
            .await?;
        if response.status() >= 400 {
            return Some(response);
        }
        // The file owns the representation and validators, not the discarded CGI body.
        for (name, value) in php.headers() {
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "content-disposition"
                    | "content-language"
                    | "set-cookie"
                    | "vary"
                    | "content-security-policy"
                    | "content-security-policy-report-only"
                    | "referrer-policy"
                    | "x-content-type-options"
                    | "x-frame-options"
                    | "permissions-policy"
                    | "strict-transport-security"
            ) {
                response.push_header(name, value);
            }
        }
        let bytes = response
            .headers()
            .iter()
            .try_fold(0usize, |total, (name, value)| {
                total
                    .checked_add(name.len())?
                    .checked_add(value.len())?
                    .checked_add(4)
            })?;
        (bytes as u64 <= self.config.max_response_header_bytes.as_u64()).then_some(response)
    }

    fn download_path(&self, target: NativePhpOffload) -> Option<String> {
        let path = match target {
            NativePhpOffload::Redirect(value) => {
                let uri = fluxheim_php_fpm::php_static_offload_uri_target(&value).ok()?;
                if !fluxheim_common::path_safety::safe_forward_path(uri) {
                    return None;
                }
                percent_encoding::percent_decode_str(uri)
                    .decode_utf8()
                    .ok()?
                    .into_owned()
            }
            NativePhpOffload::Sendfile(value) => {
                let root = fluxheim_php_fpm::php_fpm_wire_root(self.fpm_root.to_str()?)?;
                let local = fluxheim_php_fpm::php_static_offload_x_sendfile_local_path(
                    &self.root,
                    Path::new(&root),
                    &value,
                )
                .ok()?;
                // Check the original spelling too: Path components normalize repeated
                // separators and interior dots. Never use an FPM path for local I/O.
                #[cfg(windows)]
                let (root, value) = (root.replace('\\', "/"), value.replace('\\', "/"));
                let relative = value.strip_prefix(root.trim_end_matches('/'))?;
                if local != self.root.join(relative.strip_prefix('/')?) {
                    return None;
                }
                relative.to_owned()
            }
        };
        let config = &self.config;
        if !path.is_ascii()
            || !path.strip_prefix('/')?.split('/').all(|segment| {
                fluxheim_php_fpm::valid_php_segment(segment, true)
                    && segment.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'-' | b'_')
                    })
            })
            || !config
                .offload_path_prefixes
                .iter()
                .any(|prefix| path.starts_with(prefix))
            || !fluxheim_php_fpm::php_static_offload_file_allowed(
                Path::new(&path),
                &config.allowed_extensions,
            )
            || !fluxheim_php_fpm::php_segment_has_allowed_extension(
                &path,
                &config.offload_extensions,
            )
        {
            return None;
        }
        // Also protect case-insensitive filesystems, even for differently cased denies.
        if config.deny_path_prefixes.iter().any(|deny| {
            path.get(..deny.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(deny))
                && (deny.ends_with('/')
                    || path.len() == deny.len()
                    || path.as_bytes().get(deny.len()) == Some(&b'/'))
        }) {
            return None;
        }
        Some(path)
    }
}
