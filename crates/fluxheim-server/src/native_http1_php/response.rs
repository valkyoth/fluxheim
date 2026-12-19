use std::io;

use fluxheim_config::PhpConfig;

use crate::NativeHttp1Response;

use super::NativePhpResponsePlan;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum NativePhpOffload {
    Redirect(String),
    Sendfile(String),
}

fn invalid_control() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid FastCGI response control",
    )
}

fn single_control<'a>(
    headers: &'a [(String, String)],
    stripped: &[String],
    field: &str,
) -> io::Result<Option<&'a str>> {
    let mut values = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(field));
    let Some((_, value)) = values.next() else {
        return Ok(None);
    };
    if value.is_empty()
        || value.len() > 4096
        || values.next().is_some()
        || stripped.iter().any(|name| name.eq_ignore_ascii_case(field))
    {
        return Err(invalid_control());
    }
    Ok(Some(value))
}

fn expiry_policy(
    headers: &[(String, String)],
    stripped: &[String],
    php: &PhpConfig,
) -> io::Result<Option<u64>> {
    let Some(value) = single_control(headers, stripped, "x-accel-expires")? else {
        return Ok(None);
    };
    let digits = value.strip_prefix(['@', '-']).unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid_control());
    }
    let ttl = fluxheim_php_fpm::php_x_accel_expires_ttl_secs(value).ok_or_else(invalid_control)?;
    let values = |field: &'static str| {
        headers
            .iter()
            .filter(move |(name, _)| name.eq_ignore_ascii_case(field))
            .map(|(_, value)| value.as_str())
    };
    // Test the unfiltered headers: hiding a field must never grant freshness.
    if ttl == 0
        || values("set-cookie").next().is_some()
        || values("vary").any(|v| v.split(',').any(|f| f.trim() == "*"))
        || fluxheim_php_fpm::php_origin_cache_policy_is_restrictive(
            values("cache-control"),
            values("pragma"),
        )
    {
        return Ok(Some(0));
    }
    if php.ignore_origin_cache_headers
        || ["cache-control", "expires", "pragma"]
            .iter()
            .any(|field| values(field).next().is_some())
        || stripped
            .iter()
            .any(|name| name.eq_ignore_ascii_case("cache-control"))
    {
        return Ok(None);
    }
    Ok(Some(ttl.min(31_536_000)))
}

pub(crate) fn native_php_response_plan(
    stdout: &[u8],
    php: &PhpConfig,
    request_method: &str,
) -> io::Result<NativePhpResponsePlan> {
    let parsed = fluxheim_php_fpm::parse_php_response(
        stdout,
        php.max_response_bytes.as_u64(),
        php.max_response_header_bytes.as_u64(),
    )?;
    // Connection-nominated fields can hide cache directives during filtering.
    let cache_forbidden = parsed.headers.len() > 256
        || parsed
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("connection"));
    let connection_values = parsed
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .map(|(_, value)| value.as_str());
    let headers_to_strip = fluxheim_php_fpm::php_response_headers_to_strip(
        connection_values,
        &php.hide_response_headers,
    );
    let redirect = single_control(&parsed.headers, &headers_to_strip, "x-accel-redirect")?;
    let sendfile = single_control(&parsed.headers, &headers_to_strip, "x-sendfile")?;
    let offload = match (redirect, sendfile) {
        (None, None) => None,
        _ if parsed.status != 200
            || !matches!(request_method, "GET" | "HEAD")
            || php.offload_path_prefixes.is_empty()
            || php.offload_extensions.is_empty() =>
        {
            return Err(invalid_control());
        }
        (Some(path), None) => Some(NativePhpOffload::Redirect(path.to_owned())),
        (None, Some(path)) => Some(NativePhpOffload::Sendfile(path.to_owned())),
        (Some(_), Some(_)) => return Err(invalid_control()),
    };
    let expiry_hint = expiry_policy(&parsed.headers, &headers_to_strip, php)?;
    if parsed.status < 200 {
        return Err(invalid_control());
    }
    let bodyless = matches!(parsed.status, 204 | 205 | 304);
    let body_len = parsed.body.len() as u64;
    let body = if bodyless || offload.is_some() || request_method.eq_ignore_ascii_case("HEAD") {
        Vec::new()
    } else {
        parsed.body
    };
    let mut response =
        NativeHttp1Response::new(parsed.status, native_php_status_reason(parsed.status), body);
    if !bodyless {
        response = response.with_content_length(body_len);
    }
    for (name, value) in parsed.headers {
        if native_php_response_header_stripped(&name, &headers_to_strip) {
            continue;
        }
        response.push_header(name, value);
    }
    if php.ignore_origin_cache_headers {
        response.remove_header("cache-control");
        response.remove_header("expires");
        response.remove_header("pragma");
    }

    if expiry_hint == Some(0) {
        response.remove_header("cache-control");
        response.remove_header("expires");
        response.push_header("cache-control", "private, no-store");
    }
    let intercept_status = fluxheim_php_fpm::php_should_intercept_error_status(
        parsed.status,
        php.error_pages.iter().map(|page| page.status),
        &php.intercept_error_statuses,
    )
    .then_some(parsed.status);
    Ok(NativePhpResponsePlan {
        response,
        intercept_status,
        offload,
        expiry_hint,
        cache_forbidden,
    })
}

fn native_php_response_header_stripped(name: &str, headers_to_strip: &[String]) -> bool {
    name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("x-accel-expires")
        || fluxheim_php_fpm::PHP_STATIC_OFFLOAD_RESPONSE_HEADERS
            .iter()
            .any(|internal| name.eq_ignore_ascii_case(internal))
        || headers_to_strip
            .iter()
            .any(|header| name.eq_ignore_ascii_case(header))
}

fn native_php_status_reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}
