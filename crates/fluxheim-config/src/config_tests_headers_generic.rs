use super::super::*;

#[test]
fn rejects_invalid_response_header_value() {
    let config: Config = toml::from_str(
        r#"
            [headers.response]
            x_frame_options = "DENY\nx-bad: injected"
            "#,
    )
    .unwrap();

    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidResponseHeaderValue {
            field: "headers.response.x_frame_options"
        })
    );
}

#[test]
fn response_literals_are_not_request_templates() {
    for value in [
        r#"{"tenant":"{host}","ids":[1,2]}"#,
        "{not-a-variable}",
        "{",
        "}",
        "{host}",
        "{request_id}",
    ] {
        let mut headers = crate::HeaderPolicyConfig::default();
        headers.response.add.insert("x-result".into(), value.into());
        let mut child = crate::VhostHeaderPolicyConfig::default();
        child
            .response
            .append
            .insert("x-more".into(), crate::HeaderValues::One(value.into()));
        child.validate().unwrap();
        headers.with_vhost_overlay(&child).validate().unwrap();
        headers.request.add.insert("x-request".into(), value.into());
        if matches!(value, "{host}" | "{request_id}") {
            headers.validate().unwrap();
        } else if value != "}" {
            assert!(matches!(
                headers.validate(),
                Err(ConfigError::InvalidHeaderTemplate { .. })
            ));
        }
    }
}

#[test]
fn response_literals_still_require_valid_field_bytes() {
    for value in ["", "  ", "{\r}", "{\n}", "a\tb", "v\x7f", "v\0", "\x1f"] {
        let mut headers = crate::HeaderPolicyConfig::default();
        headers
            .response
            .operations
            .add
            .insert("x-value".into(), value.into());
        assert!(matches!(
            headers.validate(),
            Err(ConfigError::InvalidHeaderValue { .. })
        ));
        let mut child = crate::VhostHeaderPolicyConfig::default();
        child
            .response
            .append
            .insert("x-value".into(), crate::HeaderValues::One(value.into()));
        assert!(matches!(
            child.validate(),
            Err(ConfigError::InvalidHeaderValue { .. })
        ));
    }
}

#[test]
fn rejects_invalid_generic_header_name() {
    let config: Config = toml::from_str(
        r#"
            [headers.response.set]
            "bad header" = "value"
            "#,
    )
    .unwrap();

    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidHeaderName {
            field: "headers.response",
            name: "bad header".to_owned()
        })
    );
}

#[test]
fn rejects_invalid_generic_header_value() {
    let config: Config = toml::from_str(
        r#"
            [headers.request.set]
            x-test = "ok\nx-bad: injected"
            "#,
    )
    .unwrap();

    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidHeaderValue {
            field: "headers.request",
            name: "x-test".to_owned()
        })
    );
}

#[test]
fn rejects_tab_in_static_header_values() {
    let config: Config = toml::from_str(
        r#"
            [headers.request.set]
            x-test = "field1\tfield2"
            "#,
    )
    .unwrap();

    assert_eq!(
        config.validate(),
        Err(ConfigError::InvalidHeaderValue {
            field: "headers.request",
            name: "x-test".to_owned()
        })
    );
}
