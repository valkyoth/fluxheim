use super::{ConfigTesterProfile, validate_profile_config};
use crate::config::Config;
use ConfigTesterProfile::*;
use clap::ValueEnum;

const PORTABLE: &[ConfigTesterProfile] = &[Full, Wasm, Cache, Proxy, Php, LoadBalancer];
const VHOST: &str = "[[vhosts]]\nname = 'app'\nhosts = ['app.test']\n";
const ROUTE: &str = "[[vhosts.routes]]\nname = 'api'\npath_prefix = '/api'\n";

fn permits(source: &str, allowed: &[ConfigTesterProfile]) {
    let config: Config = toml::from_str(source).unwrap();
    for &profile in PORTABLE {
        let result = validate_profile_config(&config, profile);
        assert_eq!(
            result.is_ok(),
            allowed.contains(&profile),
            "{source}: {profile:?} {result:?}"
        );
    }
}

#[test]
fn cli_names_and_selected_build_are_unambiguous() {
    for profile in ConfigTesterProfile::value_variants() {
        assert_eq!(
            ConfigTesterProfile::from_str(profile.as_str(), false).unwrap(),
            *profile
        );
    }
    assert_eq!(
        Custom.capabilities().contains(&"wasm"),
        cfg!(feature = "wasm")
    );
    assert_eq!(
        Custom.capabilities().contains(&"php-fpm"),
        cfg!(feature = "php-fpm")
    );
    assert_eq!(
        Custom.capabilities().contains(&"metrics"),
        cfg!(feature = "metrics")
    );
    assert_eq!(
        Custom.capabilities().contains(&"tls-openssl"),
        cfg!(feature = "tls-openssl")
    );
    assert!(!Development.capabilities().contains(&"wasm"));
}

#[test]
fn all_effective_scopes_have_the_same_feature_requirements() {
    for (prefix, section) in [
        (String::new(), ""),
        (VHOST.to_owned(), "vhosts."),
        (format!("{VHOST}{ROUTE}"), "vhosts.routes."),
    ] {
        let scoped = |name, settings| format!("{prefix}[{section}{name}]\n{settings}\n");
        let proxy = scoped("proxy", "upstream = '127.0.0.1:8081'");
        permits(&proxy, PORTABLE);
        let config: Config = toml::from_str(&proxy).unwrap();
        assert!(validate_profile_config(&config, WebPhp).is_err());
        permits(
            &scoped("proxy", "upstreams = ['127.0.0.1:8081','127.0.0.1:8082']"),
            &[Full, Wasm, LoadBalancer],
        );
        permits(&scoped("proxy.mirror", "enabled = true"), &[Full, Wasm]);
        permits(&scoped("web", "root = '/srv'"), &[Full, Wasm, Php]);
        for sub in ["cache", "cache.disk", "cache.memory", "cache.peer_fill"] {
            permits(&scoped(sub, "enabled = true"), &[Full, Wasm, Cache]);
            permits(&scoped(sub, "enabled = false"), PORTABLE);
        }
        permits(
            &scoped("cache", "local_static = true"),
            &[Full, Wasm, Cache],
        );
        permits(
            &scoped(
                "compression",
                "enabled = true\ngzip = true\nbrotli = true\nzstd = true",
            ),
            PORTABLE,
        );
        if !section.is_empty() {
            let code = scoped("php", "enabled = true\nroot = '/srv'");
            permits(&code, &[Php]);
            let config = toml::from_str(&code).unwrap();
            validate_profile_config(&config, WebPhp).unwrap();
        }
    }
}

#[test]
fn opt_in_services_and_providers_are_target_specific() {
    for section in [
        "geoip",
        "stream",
        "metrics",
        "metrics.otlp",
        "tracing",
        "tracing.otlp",
    ] {
        permits(&format!("[{section}]\nenabled = true"), &[Full, Wasm]);
        permits(&format!("[{section}]\nenabled = false"), PORTABLE);
    }
    permits("[udp]\nenabled = true", &[]);
    permits("[wasm]\nenabled = true", &[Wasm]);
    permits("[cache_purger]\nenabled = true", &[Full, Wasm, Cache]);
    permits("[tls.acme]\nenabled = true", PORTABLE);
    permits("[tls]\nenabled = true\nbackend = 'openssl'", &[]);
    permits("[tls]\nenabled = true\nbackend = 'rustls'", PORTABLE);
    permits("[tls.fips]\nrequired = true", &[]);
    permits("[tls.iso19790]\nrequired = true", &[]);
}

#[test]
fn development_policy_does_not_change_with_tester_build() {
    let php = format!("{VHOST}[vhosts.php]\nenabled = true\nroot = '/srv'");
    let config = toml::from_str(&php).unwrap();
    validate_profile_config(&config, Development).unwrap();
    assert_eq!(
        validate_profile_config(&config, Custom).is_ok(),
        cfg!(feature = "php-fpm")
    );
    let wasm = toml::from_str("[wasm]\nenabled = true").unwrap();
    assert!(validate_profile_config(&wasm, Development).is_err());
    validate_profile_config(&wasm, Wasm).unwrap();
}
