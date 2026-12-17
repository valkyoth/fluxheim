use crate::cache_control_directive_blocks_compression;

/// Callers must also flag application-specific secrets and reflection that
/// cannot be inferred from standard HTTP fields. No body sniffing is done.
pub struct CompressionContext<'a> {
    pub request_headers: &'a [(String, String)],
    pub response_headers: &'a [(String, String)],
    pub authenticated_request: bool,
    pub contains_secret: bool,
    pub reflects_untrusted_input: bool,
    pub static_file: bool,
}

/// Single-use proof that the supplied context passed the policy.
///
/// ```compile_fail
/// let approval = fluxheim_compression::CompressionApproval(());
/// ```
pub struct CompressionApproval(());

fn sensitive(name: &str) -> bool {
    [
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-csrf-token",
        "x-xsrf-token",
        "x-auth-token",
    ]
    .iter()
    .any(|field| name.eq_ignore_ascii_case(field))
}

pub fn response_blocks_compression(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        sensitive(name)
            || name.eq_ignore_ascii_case("set-cookie")
            || name.eq_ignore_ascii_case("authentication-info")
            || name.eq_ignore_ascii_case("proxy-authentication-info")
            || (name.eq_ignore_ascii_case("vary") && value.split(',').any(|v| sensitive(v.trim())))
            || (name.eq_ignore_ascii_case("cache-control")
                && value
                    .split(',')
                    .any(cache_control_directive_blocks_compression))
    })
}

pub fn approve_compression(context: CompressionContext<'_>) -> Option<CompressionApproval> {
    if context.authenticated_request
        || context.contains_secret
        || context.reflects_untrusted_input
        || context.request_headers.iter().any(|(name, value)| {
            sensitive(name)
                || (name.eq_ignore_ascii_case("cache-control")
                    && value
                        .split(',')
                        .any(cache_control_directive_blocks_compression))
        })
        || response_blocks_compression(context.response_headers)
    {
        return None;
    }

    // A quoted extension argument containing ",public," is not an opt-in.
    // Conservatively require a bare public directive on an unquoted line.
    let public = context.response_headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("cache-control")
            && !value.contains('"')
            && value
                .split(',')
                .any(|directive| directive.trim().eq_ignore_ascii_case("public"))
    });
    (context.static_file || public).then_some(CompressionApproval(()))
}
