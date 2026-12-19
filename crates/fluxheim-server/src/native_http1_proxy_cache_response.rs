use crate::native_http1_cache::NativeMemoryCacheEntry;
use crate::native_http1_proxy_cache_slice::{
    native_cached_full_body_range_request, native_cached_range_response,
};
use crate::{NativeHttp1Request, NativeHttp1Response};
use fluxheim_cache::CacheRangeRequest;

pub(crate) fn native_entry_first_header(
    entry: &NativeMemoryCacheEntry,
    name: &str,
) -> Option<String> {
    entry
        .headers
        .iter()
        .find_map(|(header_name, value)| header_name.eq_ignore_ascii_case(name).then_some(value))
        .cloned()
}

pub(crate) fn native_cached_hit_response(
    entry: &NativeMemoryCacheEntry,
    request: &NativeHttp1Request,
    range: Option<CacheRangeRequest>,
) -> NativeHttp1Response {
    if let Some(response) = conditional_response(request, entry.status, &entry.headers) {
        return response;
    }
    if entry.status == 206 {
        return entry.to_response();
    }
    if let Some(range) = range.or_else(|| native_cached_full_body_range_request(entry, request)) {
        native_cached_range_response(entry, range)
    } else {
        entry.to_response()
    }
}

pub(crate) fn conditional_response(
    request: &NativeHttp1Request,
    status: u16,
    headers: &[(String, String)],
) -> Option<NativeHttp1Response> {
    if request.method != "GET" || !matches!(status, 200 | 206) {
        return None;
    }
    let field = |key| {
        headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.as_str())
    };
    let status = crate::native_http1_static_web::with_static_conditions(request, |conditions| {
        fluxheim_web::representation_precondition_status(
            conditions,
            field("etag"),
            field("last-modified").and_then(|v| httpdate::parse_http_date(v).ok()),
        )
    })?;
    if status == 412 {
        return Some(NativeHttp1Response::new(
            412,
            "Precondition Failed",
            Vec::new(),
        ));
    }
    let mut response = NativeHttp1Response::new(304, "Not Modified", Vec::new());
    for (name, value) in headers {
        if native_cached_not_modified_response_header_preserved(name) {
            response.push_header(name.clone(), value.clone());
        }
    }
    Some(response)
}

fn native_cached_not_modified_response_header_preserved(name: &str) -> bool {
    !name.eq_ignore_ascii_case("content-length")
        && !name.eq_ignore_ascii_case("content-range")
        && !name.eq_ignore_ascii_case("accept-ranges")
}
