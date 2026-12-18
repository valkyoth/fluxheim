#![no_main]

use std::net::{IpAddr, Ipv4Addr};

use fluxheim_config::{ResponseHeaderRewriteConfig, ResponseHeaderRewriteRuleConfig};
use fluxheim_headers::{
    ForwardedProto, IncomingHttpVersion, build_forwarded_header, join_forwarded_request_header,
    parse_x_forwarded_for_ip, request_header_policy, rewrite_header_prefix, rewrite_refresh_url,
    rewrite_set_cookie_value, trusted_forwarded_chain,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let split = data.len() / 2;
    let first = String::from_utf8_lossy(&data[..split]);
    let second = String::from_utf8_lossy(&data[split..]);

    let _ = parse_x_forwarded_for_ip(&first);
    let _ = build_forwarded_header(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(&first),
        ForwardedProto::Https,
    );
    let fields = [first.as_ref(), second.as_ref()];
    let _ = trusted_forwarded_chain(IpAddr::V4(Ipv4Addr::LOCALHOST), fields.into_iter(), &|ip| {
        ip.is_loopback()
    });
    for name in ["accept", "cookie", "authorization", first.as_ref()] {
        let _ = join_forwarded_request_header(name, fields.into_iter());
    }
    let headers = vec![
        ("connection".into(), first.to_string()),
        ("transfer-encoding".into(), second.to_string()),
    ];
    let _ = request_header_policy(IncomingHttpVersion::Http1, None, &headers);
    let _ = request_header_policy(
        IncomingHttpVersion::Http2,
        Some(fluxheim_headers::RequestControlData {
            scheme: Some("https"),
            authority: "public.example",
        }),
        &[(first.to_string(), second.to_string())],
    );

    let rules = [ResponseHeaderRewriteRuleConfig {
        from: "http://backend.internal".to_owned(),
        to: "https://public.example".to_owned(),
    }];
    let _ = rewrite_header_prefix(&first, &rules);
    let _ = rewrite_refresh_url(&first, &rules);

    let rewrite = ResponseHeaderRewriteConfig {
        cookie_domain: vec![ResponseHeaderRewriteRuleConfig {
            from: "backend.internal".to_owned(),
            to: "public.example".to_owned(),
        }],
        cookie_path: vec![ResponseHeaderRewriteRuleConfig {
            from: "/internal".to_owned(),
            to: "/".to_owned(),
        }],
        ..ResponseHeaderRewriteConfig::default()
    };
    let _ = rewrite_set_cookie_value(&second, &rewrite);
});
