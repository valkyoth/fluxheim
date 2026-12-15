use crate::Config;

fn recipe() -> Config {
    toml::from_str(include_str!("../../../examples/headers/cors.toml")).unwrap()
}

#[test]
fn cors_recipe_validates_and_route_lists_replace_parent_lists() {
    let mut config = recipe();
    let _process_root = crate::config::tests::prepare_guide_process_paths(&mut config);
    config.validate().unwrap();
    let vhost = &config.vhosts[0];
    let effective = config
        .headers
        .with_vhost_overlay(&vhost.headers)
        .with_vhost_overlay(&vhost.routes[0].headers);
    assert_eq!(
        effective.cors.allow_origins,
        ["https://reports.example.test"]
    );
    assert_eq!(effective.cors.allow_methods, ["POST"]);
    assert_eq!(effective.cors.allow_headers, ["content-type"]);
    assert!(effective.cors.expose_headers.is_empty());
    assert!(effective.cors.allow_credentials);
    assert_eq!(effective.cors.max_age_secs, Some(0));
}

#[test]
fn cors_documented_limits_and_invalid_values_are_rejected() {
    for case in 0..16 {
        let mut config = recipe();
        let _process_root = crate::config::tests::prepare_guide_process_paths(&mut config);
        let cors = &mut config.headers.cors;
        match case {
            0 => cors.allow_origins.clear(),
            1 => cors.allow_methods.clear(),
            2 => cors.allow_origins = vec!["*".into()],
            3 => cors.allow_origins.push("*".into()),
            4 => cors.allow_origins = vec!["null".into()],
            5 => cors.allow_origins = vec!["https://app.example.test/".into()],
            6 => cors.allow_origins = vec!["https://user:secret@app.example.test".into()],
            7 => cors.allow_methods = vec!["get".into()],
            8 => cors.allow_headers.push("Content-Type".into()),
            9 => cors.expose_headers = vec!["bad name".into()],
            10 => cors.max_age_secs = Some(86_401),
            11 => {
                cors.allow_origins = (0..65)
                    .map(|n| format!("https://{n}.example.test"))
                    .collect()
            }
            12 => cors.allow_methods = (0..33).map(|n| format!("METHOD{n}")).collect(),
            13 => cors.allow_headers = (0..65).map(|n| format!("x-{n}")).collect(),
            14 => cors.expose_headers = (0..65).map(|n| format!("x-{n}")).collect(),
            _ => cors.allow_origins.push("https://APP.example.test".into()),
        }
        assert!(config.validate().is_err(), "case {case}");
    }
}

#[test]
fn cors_requires_explicit_methods_and_request_headers_at_every_scope() {
    for credentials in [false, true] {
        for field in ["allow_methods", "allow_headers"] {
            for scope in ["global", "vhost", "route"] {
                for mixed in [false, true] {
                    let mut config = recipe();
                    let _root = crate::config::tests::prepare_guide_process_paths(&mut config);
                    config.headers.cors.allow_credentials = credentials;
                    let mut values = vec!["*".to_owned()];
                    if mixed {
                        values.push(
                            if field == "allow_methods" {
                                "POST"
                            } else {
                                "authorization"
                            }
                            .into(),
                        );
                    }
                    if scope == "global" {
                        if field == "allow_methods" {
                            config.headers.cors.allow_methods = values;
                        } else {
                            config.headers.cors.allow_headers = values;
                        }
                    } else {
                        let vhost = &mut config.vhosts[0];
                        let cors = if scope == "vhost" {
                            &mut vhost.headers.cors
                        } else {
                            &mut vhost.routes[0].headers.cors
                        };
                        if field == "allow_methods" {
                            cors.allow_methods = Some(values);
                        } else {
                            cors.allow_headers = Some(values);
                        }
                    }
                    let message = config.validate().unwrap_err().to_string();
                    assert!(
                        message.contains(field) && message.contains("explicit"),
                        "{message}"
                    );
                }
            }
        }
    }
}

#[test]
fn cors_exposure_is_separate_from_request_admission_and_checks_inheritance() {
    let mut config = recipe();
    let _root = crate::config::tests::prepare_guide_process_paths(&mut config);
    config.headers.cors.allow_credentials = false;
    config.headers.cors.allow_methods.push("MY-VERB".into());
    config.headers.cors.expose_headers = vec!["*".into()];
    config.validate().unwrap();

    config.vhosts[0].headers.cors.allow_credentials = Some(true);
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("expose_headers")
    );
    config.vhosts[0].headers.cors.expose_headers = Some(vec!["x-result".into()]);
    config.validate().unwrap();
    config.vhosts[0].routes[0].headers.cors.expose_headers = Some(vec!["*".into()]);
    assert!(config.validate().is_err());
    config.vhosts[0].routes[0].headers.cors.allow_credentials = Some(false);
    config.validate().unwrap();
    config.vhosts[0].routes[0].headers.cors.expose_headers = Some(vec!["*".into(), "x-id".into()]);
    assert!(config.validate().is_err());
}
