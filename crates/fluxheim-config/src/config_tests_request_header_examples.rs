use crate::Config;

const RECIPE: &str = include_str!("../../../examples/headers/request.toml");

#[test]
fn request_header_recipe_and_modes_validate() {
    for mode in ["off", "replace", "append"] {
        let source = RECIPE.replace(
            "x_forwarded_for = \"replace\"",
            &format!("x_forwarded_for = \"{mode}\""),
        );
        let mut config: Config = toml::from_str(&source).unwrap();
        let _process_root = crate::config::tests::prepare_guide_process_paths(&mut config);
        config.validate().unwrap();
        assert!(config.server.trusted_proxies.is_empty());
    }
}

#[test]
fn request_header_guide_rejects_invalid_and_unsafe_templates() {
    for value in [
        "{unknown}",
        "{http.cookie}",
        "{http.authorization}",
        "{http.x-forwarded-for}",
        "{http.custom}",
        "bad}{host}",
        "{http.bad name}",
        "{host",
        "bad\nvalue",
    ] {
        let mut config: Config = toml::from_str(RECIPE).unwrap();
        let _process_root = crate::config::tests::prepare_guide_process_paths(&mut config);
        config
            .headers
            .request
            .add
            .insert("x-test".into(), value.into());
        assert!(config.validate().is_err(), "{value:?}");
    }
    for value in [
        "{tls.cipher}",
        "{tls.version}",
        "{tls.client_cert_sha256}",
        "{tls.client_cert_organization}",
    ] {
        let mut config: Config = toml::from_str(RECIPE).unwrap();
        let _process_root = crate::config::tests::prepare_guide_process_paths(&mut config);
        config
            .headers
            .request
            .append
            .insert("x-tls".into(), crate::HeaderValues::One(value.into()));
        assert!(config.validate().is_err(), "{value}");
    }
}

#[test]
fn request_header_agent_and_tls_metadata_validate() {
    let mut config: Config = toml::from_str(RECIPE).unwrap();
    let _process_root = crate::config::tests::prepare_guide_process_paths(&mut config);
    for (name, value) in [
        ("x-agent", "{http.user-agent}"),
        ("x-cipher", "{tls.cipher}"),
        ("x-organization", "{tls.client_cert_organization}"),
        ("host", "{host}"),
    ] {
        config.headers.request.add.insert(name.into(), value.into());
    }
    config.validate().unwrap();
}

#[test]
fn request_template_limits_and_input_names_match_the_renderer() {
    let validate = |value: &str| {
        crate::config_header::validate_dynamic_header_template("headers.request", "x-test", value)
    };
    assert!(validate(&"a".repeat(8192)).is_ok());
    assert!(validate(&"a".repeat(8193)).is_err());
    assert!(validate(&"{host}".repeat(64)).is_ok());
    assert!(validate(&"{host}".repeat(65)).is_err());
    for name in [
        "http.authorization",
        "http.cookie",
        "http.x-request-id",
        "route.regex.+1",
    ] {
        assert!(validate(&format!("{{{name}}}")).is_err());
    }
}
