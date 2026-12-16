use crate::{CacheKey, CacheRequest, append_cache_key_component};
use fluxheim_config::{CacheConfig, normalize_host};

/// A configured TTL limits an application's grant; it cannot grant sharing.
pub fn fastcgi_shared_ttl<'a>(
    cache_control: impl IntoIterator<Item = &'a str>,
    limit: u32,
) -> Option<u32> {
    let policy =
        crate::headers_directives::parse_response_cache_control_values(cache_control).ok()?;
    let ttl = policy.freshness_secs.unwrap_or(limit).min(limit);
    (policy.explicitly_shared && policy.shared_rejection.is_none() && ttl > 0).then_some(ttl)
}

/// Primary identity shared by serving and exact purge. Scheme, full authority,
/// CGI script and response Vary fields select variants below this primary.
pub fn fastcgi_cache_key(config: &CacheConfig, request: &CacheRequest<'_>) -> Option<CacheKey> {
    if !config.enabled
        || !config.fastcgi
        || !config.has_enabled_tier()
        || request.method != "GET"
        || !config.methods.iter().any(|method| method == "GET")
        || request.query.is_some()
        || !plain_page_path(request.path)
    {
        return None;
    }
    let host = normalize_host(request.host?)?;
    let mut key = String::from("fluxheim-fastcgi-v1;");
    if let Some(namespace) = config.key_namespace.as_deref() {
        append_cache_key_component(&mut key, "namespace", namespace);
    }
    append_cache_key_component(&mut key, "method", "GET");
    append_cache_key_component(&mut key, "host", &host);
    append_cache_key_component(&mut key, "path", request.path);
    Some(CacheKey::new(key))
}

pub fn plain_page_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && path.split('/').all(|segment| {
            !segment.starts_with('.')
                && !segment.ends_with('.')
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'~'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fastcgi_requires_a_real_shared_directive_and_respects_both_limits() {
        assert_eq!(fastcgi_shared_ttl([], 60), None);
        for value in [
            "max-age=20",
            "public=1",
            "not-public",
            "s-maxage=0",
            "public, max-age=0",
            "public, private",
            "public, no-cache",
            "no-store, s-maxage=10",
            "s-maxage=10, s-maxage=30",
            "s-maxage=oops",
            r#"ext="abc, public, s-maxage=10, def""#,
        ] {
            assert_eq!(fastcgi_shared_ttl([value], 60), None, "{value}");
        }
        assert_eq!(fastcgi_shared_ttl(["PUBLIC"], 60), Some(60));
        assert_eq!(fastcgi_shared_ttl(["public", "max-age=20"], 60), Some(20));
        assert_eq!(fastcgi_shared_ttl(["s-maxage=90"], 60), Some(60));
        assert_eq!(
            fastcgi_shared_ttl(["max-age=90", "S-Maxage=10"], 60),
            Some(10)
        );
        assert_eq!(fastcgi_shared_ttl(["public", "no-store"], 60), None);
    }

    #[test]
    fn fastcgi_keys_are_explicit_separate_and_indexable() {
        let mut config = CacheConfig {
            enabled: true,
            ..Default::default()
        };
        config.memory.enabled = true;
        let mut request = CacheRequest {
            host: Some("page.example"),
            method: "GET",
            path: "/news/",
            query: None,
        };
        assert!(fastcgi_cache_key(&config, &request).is_none());
        config.fastcgi = true;
        let key = fastcgi_cache_key(&config, &request).unwrap();
        assert_eq!(
            crate::purge_index::cache_primary_component(key.as_str(), "path").as_deref(),
            Some("/news/")
        );
        request.host = Some("news.example");
        assert_ne!(fastcgi_cache_key(&config, &request), Some(key));
        request.path = "/asset.png";
        assert!(crate::image_cache_key(&config, &request).is_none());
        for path in ["/", "/story-1", "/article.html", "/photos/old/"] {
            request.path = path;
            assert!(fastcgi_cache_key(&config, &request).is_some());
        }
        for path in [
            "",
            "/a/..",
            "//a",
            "/%61",
            "/news?token",
            "/./x",
            "/.private",
            "/a;b",
        ] {
            request.path = path;
            assert!(fastcgi_cache_key(&config, &request).is_none());
        }
        request.path = "/";
        request.query = Some("v=1");
        assert!(fastcgi_cache_key(&config, &request).is_none());
        request.query = None;
        request.method = "POST";
        assert!(fastcgi_cache_key(&config, &request).is_none());
    }
}
