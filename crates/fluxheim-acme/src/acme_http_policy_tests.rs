use super::*;

#[test]
fn directory_refresh_checks_nonce_even_after_a_valid_probe() {
    let origin = endpoint_authority("https://ca.test/directory").unwrap();
    for (nonce, valid) in [
        ("https://ca.test/nonce", true),
        ("https://ca.test/bad nonce", false),
        ("https://ca.test/nonce#fragment", false),
        ("https://other.test/nonce", false),
        ("/nonce", false),
    ] {
        let body = serde_json::to_vec(&serde_json::json!({
            "newNonce": nonce,
            "newAccount": "https://ca.test/account",
            "newOrder": "https://ca.test/order",
        }))
        .unwrap();
        assert_eq!(
            parse_directory(&origin, http::StatusCode::OK, &body).is_ok(),
            valid
        );
        assert!(parse_directory(&origin, http::StatusCode::FOUND, &body).is_err());
    }
}

#[test]
fn issuer_tls_builder_selects_provider_for_both_root_sources() {
    let mut issuer = fluxheim_config::AcmeIssuerConfig {
        name: "test".into(),
        directory_url: "https://issuer.example/directory".into(),
        ca_bundle_file: None,
        served_ca_bundle_file: None,
        terms_of_service_agreed: false,
        terms_of_service_url: None,
        allow_unadvertised_terms_of_service: false,
        eab: None,
    };
    // Platform roots may be absent on a minimal runner; never panic.
    assert!(matches!(
        BoundedAcmeHttpClient::try_new(&issuer),
        Ok(_) | Err(BoundedAcmeHttpError::TrustStore(_))
    ));
    let dir = fluxheim_common::test_support::unique_temp_path("issuer-tls");
    std::fs::create_dir_all(&dir).unwrap();
    let ca = dir.join("ca.pem");
    std::fs::write(
        &ca,
        include_bytes!("../../../tests/fixtures/tls/localhost-cert.pem"),
    )
    .unwrap();
    issuer.ca_bundle_file = Some(ca);
    BoundedAcmeHttpClient::try_new(&issuer).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root in a disposable user namespace with a second mapped UID"]
fn root_client_rejects_foreign_eab_and_ca_files() {
    use std::os::unix::fs::PermissionsExt as _;
    let uid = rustix::process::geteuid();
    assert!(uid.is_root());
    let other = rustix::fs::Uid::from_raw(65534);
    let root = fluxheim_common::test_support::unique_temp_path("issuer-owner");
    std::fs::create_dir_all(&root).unwrap();
    let file = root.join("issuer.pem");
    std::fs::write(
        &file,
        include_bytes!("../../../tests/fixtures/tls/localhost-cert.pem"),
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let settings = fluxheim_config::AcmeExternalAccountBindingConfig {
        key_id_file: Some(file.clone()),
        hmac_key_file: Some(file.clone()),
        key_id_env: None,
        key_id_credential: None,
        hmac_key_env: None,
        hmac_key_credential: None,
    };
    let load = || crate::load_external_account_binding_from_config("test", &settings);
    for path in [&file, &root] {
        assert!(load().is_ok());
        assert!(load_ca_bundle(&file).is_ok());
        rustix::fs::chown(path, Some(other), None).unwrap();
        assert!(matches!(
            load(),
            Err(crate::AcmeSecretLoadError::FileRead { .. })
        ));
        assert!(load_ca_bundle(&file).is_err());
        rustix::fs::chown(path, Some(uid), None).unwrap();
    }
}

#[test]
fn issuer_origin_compares_https_host_and_effective_port() {
    let expected = endpoint_authority("https://issuer.example/directory").unwrap();
    for uri in [
        "https://issuer.example/new-order",
        "https://ISSUER.example:443/renewal-info/id?key=value",
    ] {
        assert!(same_origin(&expected, &uri.parse().unwrap()));
    }
    for uri in [
        "http://issuer.example/nonce",
        "https://issuer.example:8443/account",
        "https://issuer.example.other/domain",
        "https://user@issuer.example/path",
        "https://127.0.0.1/ari",
        "/relative",
    ] {
        assert!(!same_origin(&expected, &uri.parse().unwrap()), "{uri}");
    }
    let local = endpoint_authority("https://[::1]:8443/directory").unwrap();
    assert!(same_origin(
        &local,
        &"https://[::1]:8443/nonce".parse().unwrap()
    ));
    assert!(!same_origin(
        &local,
        &"https://[::1]/nonce".parse().unwrap()
    ));
}

#[test]
fn http_client_rejects_foreign_authority_before_connecting() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("https://{}", listener.local_addr().unwrap());
    let root = fluxheim_common::test_support::unique_temp_path("issuer-origin");
    std::fs::create_dir_all(&root).unwrap();
    let ca = root.join("ca.pem");
    std::fs::write(
        &ca,
        include_bytes!("../../../tests/fixtures/tls/localhost-cert.pem"),
    )
    .unwrap();
    let issuer = fluxheim_config::AcmeIssuerConfig {
        name: "fixture".into(),
        directory_url: "https://127.0.0.1/directory".into(),
        ca_bundle_file: Some(ca),
        served_ca_bundle_file: None,
        terms_of_service_agreed: false,
        terms_of_service_url: None,
        allow_unadvertised_terms_of_service: false,
        eab: None,
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let client = BoundedAcmeHttpClient::for_issuer(&issuer).await.unwrap();
            for path in ["account", "revoke", "renewal-info", "order", "challenge"] {
                let request = http::Request::post(format!("{base}/{path}"))
                    .body(BodyWrapper::default())
                    .unwrap();
                let Err(error) = client.request(request).await else {
                    panic!("foreign endpoint accepted")
                };
                assert!(
                    error
                        .to_string()
                        .contains("outside configured HTTPS issuer origin")
                );
            }
        });
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[cfg(unix)]
#[test]
fn public_ca_requires_integrity_not_confidentiality() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = fluxheim_common::test_support::unique_temp_path("ca-integrity");
    let dir = root.join("bundle");
    std::fs::create_dir_all(&dir).unwrap();
    let ca = dir.join("ca.pem");
    std::fs::write(
        &ca,
        include_bytes!("../../../tests/fixtures/tls/localhost-cert.pem"),
    )
    .unwrap();
    for mode in [0o664, 0o646, 0o666, 0o644] {
        std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(load_ca_bundle(&ca).is_ok(), mode == 0o644);
    }
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(load_ca_bundle(&ca).is_err());
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(load_ca_bundle(&ca).is_ok());
}
