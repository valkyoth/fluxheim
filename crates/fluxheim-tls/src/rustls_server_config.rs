use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use fluxheim_config::{TlsClientAuthMode, TlsConfig, TlsProtocolVersion};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, pem::PemObject};
use rustls::server::{ResolvesServerCert, VerifierBuilderError};
use rustls::{RootCertStore, SupportedProtocolVersion};
use thiserror::Error;

use crate::rustls_kx_group;
use crate::tls_input::{
    MAX_CA_BUNDLE_BYTES, MAX_CA_CERTIFICATES, MAX_CRL_BYTES, MAX_CRL_COUNT, read_bounded_file,
};
use crate::{TlsRuntimeError, rustls_alpn_protocols, rustls_cipher_suite, rustls_crypto_provider};

static TLS12_AND_13: [&SupportedProtocolVersion; 2] =
    [&rustls::version::TLS12, &rustls::version::TLS13];
static TLS13_ONLY: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS13];

#[derive(Debug, Error)]
pub enum RustlsDownstreamServerConfigError {
    #[error(transparent)]
    TlsRuntime(#[from] TlsRuntimeError),
    #[error("rustls rejected downstream TLS protocol/cipher/group policy: {0}")]
    InvalidPolicy(#[source] rustls::Error),
    #[error("tls.client_auth.ca_path is required when client auth is enabled")]
    MissingClientAuthCa,
    #[error("failed to open TLS client-auth CA bundle {path}: {source}")]
    OpenClientAuthCa {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to parse TLS client-auth CA bundle {path}: {source}")]
    ParseClientAuthCa {
        path: PathBuf,
        #[source]
        source: rustls::pki_types::pem::Error,
    },
    #[error("failed to add certificate from TLS client-auth CA bundle {path}: {source}")]
    AddClientAuthCa {
        path: PathBuf,
        #[source]
        source: rustls::Error,
    },
    #[error("TLS client-auth CA bundle {path} does not contain any certificates")]
    EmptyClientAuthCa { path: PathBuf },
    #[error("TLS client-auth CA bundle {path} contains {count} certificates; maximum is {maximum}")]
    TooManyClientAuthCa {
        path: PathBuf,
        count: usize,
        maximum: usize,
    },
    #[error("failed to open TLS client-auth CRL {path}: {source}")]
    OpenClientAuthCrl {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to parse TLS client-auth CRL {path}: {source}")]
    ParseClientAuthCrl {
        path: PathBuf,
        #[source]
        source: rustls::pki_types::pem::Error,
    },
    #[error(
        "TLS client-auth CRL bundle {path} contains {count} revocation lists; expected 1..={maximum}"
    )]
    InvalidClientAuthCrlCount {
        path: PathBuf,
        count: usize,
        maximum: usize,
    },
    #[error("failed to build TLS client certificate verifier from {path}: {source}")]
    BuildClientAuthVerifier {
        path: PathBuf,
        #[source]
        source: VerifierBuilderError,
    },
    #[error("rustls downstream listener configuration does not report FIPS mode")]
    FipsNotReported,
}

pub fn build_rustls_downstream_server_config(
    tls: &TlsConfig,
    cert_resolver: Arc<dyn ResolvesServerCert>,
    acme_tls_alpn_protocol: Option<&[u8]>,
) -> Result<rustls::ServerConfig, RustlsDownstreamServerConfigError> {
    let fips_required = tls.compliance_mode().required();
    let mut provider = rustls_crypto_provider();
    provider.cipher_suites = tls
        .effective_cipher_suites()
        .into_iter()
        .map(|cipher| rustls_cipher_suite(cipher, fips_required))
        .collect::<Result<Vec<_>, _>>()?;
    provider.kx_groups = tls
        .effective_curve_preferences()
        .into_iter()
        .map(|curve| rustls_kx_group(curve, fips_required))
        .collect::<Result<Vec<_>, _>>()?;

    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(protocol_versions(tls.effective_min_protocol()))
        .map_err(RustlsDownstreamServerConfigError::InvalidPolicy)?;
    let builder = if let Some(verifier) = rustls_client_cert_verifier(tls)? {
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut config = builder.with_cert_resolver(cert_resolver);
    config.alpn_protocols = rustls_alpn_protocols(tls, acme_tls_alpn_protocol);
    if acme_tls_alpn_protocol.is_some() || tls.client_auth.mode != TlsClientAuthMode::Off {
        // Challenge leases and client-auth policy must be checked on every connection.
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    }

    if fips_required && !config.fips() {
        return Err(RustlsDownstreamServerConfigError::FipsNotReported);
    }

    Ok(config)
}

fn protocol_versions(
    min_protocol: TlsProtocolVersion,
) -> &'static [&'static SupportedProtocolVersion] {
    match min_protocol {
        TlsProtocolVersion::Tls12 => &TLS12_AND_13,
        TlsProtocolVersion::Tls13 => &TLS13_ONLY,
    }
}

fn rustls_client_cert_verifier(
    tls: &TlsConfig,
) -> Result<
    Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
    RustlsDownstreamServerConfigError,
> {
    if tls.client_auth.mode == TlsClientAuthMode::Off {
        return Ok(None);
    }

    let ca_path = tls
        .client_auth
        .ca_path
        .as_deref()
        .ok_or(RustlsDownstreamServerConfigError::MissingClientAuthCa)?;
    let contents = read_bounded_file(ca_path, MAX_CA_BUNDLE_BYTES).map_err(|source| {
        RustlsDownstreamServerConfigError::OpenClientAuthCa {
            path: ca_path.to_path_buf(),
            source,
        }
    })?;
    let mut roots = RootCertStore::empty();
    let mut loaded = 0usize;
    for certificate in CertificateDer::pem_slice_iter(&contents) {
        let certificate =
            certificate.map_err(
                |source| RustlsDownstreamServerConfigError::ParseClientAuthCa {
                    path: ca_path.to_path_buf(),
                    source,
                },
            )?;
        if loaded >= MAX_CA_CERTIFICATES {
            return Err(RustlsDownstreamServerConfigError::TooManyClientAuthCa {
                path: ca_path.to_path_buf(),
                count: loaded + 1,
                maximum: MAX_CA_CERTIFICATES,
            });
        }
        roots.add(certificate).map_err(|source| {
            RustlsDownstreamServerConfigError::AddClientAuthCa {
                path: ca_path.to_path_buf(),
                source,
            }
        })?;
        loaded += 1;
    }
    if loaded == 0 {
        return Err(RustlsDownstreamServerConfigError::EmptyClientAuthCa {
            path: ca_path.to_path_buf(),
        });
    }

    let mut builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls_crypto_provider()),
    );
    if let Some(crl_path) = tls.client_auth.crl_path.as_deref() {
        let contents = read_bounded_file(crl_path, MAX_CRL_BYTES).map_err(|source| {
            RustlsDownstreamServerConfigError::OpenClientAuthCrl {
                path: crl_path.to_path_buf(),
                source,
            }
        })?;
        let crls = CertificateRevocationListDer::pem_slice_iter(&contents)
            .collect::<Result<Vec<_>, _>>()
            .map_err(
                |source| RustlsDownstreamServerConfigError::ParseClientAuthCrl {
                    path: crl_path.to_path_buf(),
                    source,
                },
            )?;
        if crls.is_empty() || crls.len() > MAX_CRL_COUNT {
            return Err(
                RustlsDownstreamServerConfigError::InvalidClientAuthCrlCount {
                    path: crl_path.to_path_buf(),
                    count: crls.len(),
                    maximum: MAX_CRL_COUNT,
                },
            );
        }
        builder = builder.with_crls(crls).enforce_revocation_expiration();
    }
    let builder = match tls.client_auth.mode {
        TlsClientAuthMode::Off => return Ok(None),
        TlsClientAuthMode::Required => builder,
        TlsClientAuthMode::Optional => builder.allow_unauthenticated(),
    };
    builder.build().map(Some).map_err(|source| {
        RustlsDownstreamServerConfigError::BuildClientAuthVerifier {
            path: ca_path.to_path_buf(),
            source,
        }
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use fluxheim_config::{
        Config, StaticCertificateConfig, TlsAlpnPolicy, TlsClientAuthConfig, TlsConfig,
    };

    use super::*;
    use crate::DownstreamCertificateSelector;
    use crate::RustlsDownstreamCertificateResolver;

    #[test]
    fn native_server_config_builds_with_sni_resolver_and_alpn()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let fixture = crate::test_certificates::static_certificate_file_fixture()?;
        let certificate = StaticCertificateConfig {
            cert_path: fixture.cert_path,
            key_path: fixture.key_path,
        };
        let config = Config {
            tls: TlsConfig {
                enabled: true,
                alpn: TlsAlpnPolicy::Http1AndHttp2,
                certificates: vec![certificate],
                ..TlsConfig::default()
            },
            ..Config::default()
        };
        let selector = DownstreamCertificateSelector::from_config(&config)
            .ok_or("expected downstream certificate selector")?;
        let resolver = Arc::new(RustlsDownstreamCertificateResolver::new(&selector)?);

        let server_config =
            build_rustls_downstream_server_config(&config.tls, resolver, Some(b"acme-tls/1"))?;

        assert_eq!(
            server_config.alpn_protocols,
            vec![b"acme-tls/1".to_vec(), b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        Ok(())
    }

    #[test]
    fn client_auth_ca_certificate_count_is_bounded() {
        let directory = crate::test_certificates::tls_test_directory().unwrap();
        let ca_path = directory.path().join("ca.pem");
        let certificate = std::fs::read("../../tests/fixtures/tls/localhost-cert.pem").unwrap();
        let mut file = std::fs::File::create(&ca_path).unwrap();
        for _ in 0..=MAX_CA_CERTIFICATES {
            file.write_all(&certificate).unwrap();
        }
        let tls = TlsConfig {
            client_auth: TlsClientAuthConfig {
                mode: TlsClientAuthMode::Required,
                ca_path: Some(ca_path.clone()),
                crl_path: None,
            },
            ..TlsConfig::default()
        };

        assert!(matches!(
            rustls_client_cert_verifier(&tls),
            Err(RustlsDownstreamServerConfigError::TooManyClientAuthCa { path, .. })
                if path == ca_path
        ));
    }

    #[test]
    fn client_auth_disables_resumption_for_both_optional_and_required_modes() {
        let directory = crate::test_certificates::tls_test_directory().unwrap();
        let ca_path = directory.path().join("client-ca.pem");
        std::fs::copy("../../tests/fixtures/tls/localhost-cert.pem", &ca_path).unwrap();
        let fixture = crate::test_certificates::static_certificate_file_fixture().unwrap();
        let certificate = StaticCertificateConfig {
            cert_path: fixture.cert_path,
            key_path: fixture.key_path,
        };
        let mut config = Config::default();
        config.tls.enabled = true;
        config.tls.certificates = vec![certificate];
        let selector = DownstreamCertificateSelector::from_config(&config).unwrap();
        let resolver = Arc::new(RustlsDownstreamCertificateResolver::new(&selector).unwrap());
        for mode in [TlsClientAuthMode::Optional, TlsClientAuthMode::Required] {
            config.tls.client_auth = TlsClientAuthConfig {
                mode,
                ca_path: Some(ca_path.clone()),
                crl_path: None,
            };
            let server =
                build_rustls_downstream_server_config(&config.tls, resolver.clone(), None).unwrap();
            assert_eq!(server.send_tls13_tickets, 0);
            assert!(!server.session_storage.can_cache());
        }
    }

    #[test]
    fn revoked_client_cannot_reconnect_using_prior_session_state() {
        use rustls::client::ClientConfig;
        use rustls::pki_types::{PrivateKeyDer, ServerName};
        use rustls::{ClientConnection, ServerConnection};

        fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> bool {
            for _ in 0..20 {
                if client.wants_write() {
                    let mut wire = Vec::new();
                    client.write_tls(&mut wire).unwrap();
                    server.read_tls(&mut wire.as_slice()).unwrap();
                    if let Err(error) = server.process_new_packets() {
                        eprintln!("server handshake error: {error}");
                        return false;
                    }
                }
                if server.wants_write() {
                    let mut wire = Vec::new();
                    server.write_tls(&mut wire).unwrap();
                    client.read_tls(&mut wire.as_slice()).unwrap();
                    if let Err(error) = client.process_new_packets() {
                        eprintln!("client handshake error: {error}");
                        return false;
                    }
                }
                if !client.is_handshaking() && !server.is_handshaking() && !server.wants_write() {
                    return true;
                }
            }
            eprintln!("handshake did not complete in 20 exchanges");
            false
        }

        let directory = crate::test_certificates::tls_test_directory().unwrap();
        let client = crate::test_certificates::revoked_client_certificate_fixture();
        let ca_path = directory.path().join("client-ca.pem");
        let crl_path = directory.path().join("client-crl.pem");
        std::fs::write(&ca_path, client.ca_pem).unwrap();
        let server_fixture = crate::test_certificates::static_certificate_file_fixture().unwrap();
        let server_material =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        std::fs::write(&server_fixture.cert_path, server_material.cert.pem()).unwrap();
        std::fs::write(
            &server_fixture.key_path,
            server_material.signing_key.serialize_pem(),
        )
        .unwrap();
        let mut config = Config::default();
        config.tls.enabled = true;
        config.tls.certificates = vec![StaticCertificateConfig {
            cert_path: server_fixture.cert_path.clone(),
            key_path: server_fixture.key_path,
        }];
        config.tls.client_auth = TlsClientAuthConfig {
            mode: TlsClientAuthMode::Required,
            ca_path: Some(ca_path),
            crl_path: None,
        };
        let selector = DownstreamCertificateSelector::from_config(&config).unwrap();
        let resolver = Arc::new(RustlsDownstreamCertificateResolver::new(&selector).unwrap());
        let server_before = Arc::new(
            build_rustls_downstream_server_config(&config.tls, resolver.clone(), None).unwrap(),
        );

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(server_material.cert.der().to_vec()))
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(client.client_key_pem.as_bytes()).unwrap();
        let client_config = Arc::new(
            ClientConfig::builder_with_provider(
                Arc::new(crate::provider::rustls_crypto_provider()),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![CertificateDer::from(client.client_der)], key)
            .unwrap(),
        );
        let name = ServerName::try_from("localhost").unwrap().to_owned();
        let mut first_client = ClientConnection::new(client_config.clone(), name.clone()).unwrap();
        let mut first_server = ServerConnection::new(server_before.clone()).unwrap();
        assert!(handshake(&mut first_client, &mut first_server));

        let mut repeat_client = ClientConnection::new(client_config.clone(), name.clone()).unwrap();
        let mut repeat_server = ServerConnection::new(server_before).unwrap();
        assert!(handshake(&mut repeat_client, &mut repeat_server));
        assert_eq!(
            repeat_server.handshake_kind(),
            Some(rustls::HandshakeKind::Full)
        );

        std::fs::write(&crl_path, client.crl_pem).unwrap();
        config.tls.client_auth.crl_path = Some(crl_path);
        let server_after =
            Arc::new(build_rustls_downstream_server_config(&config.tls, resolver, None).unwrap());
        let mut second_client = ClientConnection::new(client_config, name).unwrap();
        let mut second_server = ServerConnection::new(server_after).unwrap();
        assert!(!handshake(&mut second_client, &mut second_server));
    }

    #[test]
    fn client_auth_crl_rejects_revoked_certificate() {
        let directory = crate::test_certificates::tls_test_directory().unwrap();
        let fixture = crate::test_certificates::revoked_client_certificate_fixture();
        let ca_path = directory.path().join("client-ca.pem");
        let crl_path = directory.path().join("client.crl.pem");
        std::fs::write(&ca_path, fixture.ca_pem).unwrap();
        std::fs::write(&crl_path, fixture.crl_pem).unwrap();
        let mut tls = TlsConfig {
            client_auth: TlsClientAuthConfig {
                mode: TlsClientAuthMode::Required,
                ca_path: Some(ca_path),
                crl_path: None,
            },
            ..TlsConfig::default()
        };
        let certificate = CertificateDer::from(fixture.client_der);

        let verifier_without_crl = rustls_client_cert_verifier(&tls).unwrap().unwrap();
        assert!(
            verifier_without_crl
                .verify_client_cert(&certificate, &[], rustls::pki_types::UnixTime::now())
                .is_ok()
        );

        tls.client_auth.crl_path = Some(crl_path);
        let verifier_with_crl = rustls_client_cert_verifier(&tls).unwrap().unwrap();
        assert!(
            verifier_with_crl
                .verify_client_cert(&certificate, &[], rustls::pki_types::UnixTime::now())
                .is_err()
        );
    }

    #[test]
    fn client_auth_crl_rejects_malformed_input() {
        let directory = crate::test_certificates::tls_test_directory().unwrap();
        let fixture = crate::test_certificates::revoked_client_certificate_fixture();
        let ca_path = directory.path().join("client-ca.pem");
        let crl_path = directory.path().join("client.crl.pem");
        std::fs::write(&ca_path, fixture.ca_pem).unwrap();
        std::fs::write(&crl_path, b"not a CRL").unwrap();
        let tls = TlsConfig {
            client_auth: TlsClientAuthConfig {
                mode: TlsClientAuthMode::Required,
                ca_path: Some(ca_path),
                crl_path: Some(crl_path.clone()),
            },
            ..TlsConfig::default()
        };

        assert!(matches!(
            rustls_client_cert_verifier(&tls),
            Err(RustlsDownstreamServerConfigError::InvalidClientAuthCrlCount { path, count: 0, .. })
                if path == crl_path
        ));
    }

    #[test]
    fn client_auth_crl_count_is_bounded() {
        let directory = crate::test_certificates::tls_test_directory().unwrap();
        let fixture = crate::test_certificates::revoked_client_certificate_fixture();
        let ca_path = directory.path().join("client-ca.pem");
        let crl_path = directory.path().join("client-crls.pem");
        std::fs::write(&ca_path, fixture.ca_pem).unwrap();
        std::fs::write(&crl_path, fixture.crl_pem.repeat(MAX_CRL_COUNT + 1)).unwrap();
        let tls = TlsConfig {
            client_auth: TlsClientAuthConfig {
                mode: TlsClientAuthMode::Required,
                ca_path: Some(ca_path),
                crl_path: Some(crl_path.clone()),
            },
            ..TlsConfig::default()
        };

        assert!(matches!(
            rustls_client_cert_verifier(&tls),
            Err(RustlsDownstreamServerConfigError::InvalidClientAuthCrlCount {
                path,
                count,
                maximum: MAX_CRL_COUNT,
            }) if path == crl_path && count == MAX_CRL_COUNT + 1
        ));
    }

    #[test]
    fn client_auth_crl_bundle_verifies_hierarchical_client_chain() {
        let directory = crate::test_certificates::tls_test_directory().unwrap();
        let fixture = crate::test_certificates::hierarchical_client_certificate_fixture();
        let ca_path = directory.path().join("root-ca.pem");
        let crl_path = directory.path().join("client-crls.pem");
        std::fs::write(&ca_path, &fixture.root_ca_pem).unwrap();
        std::fs::write(&crl_path, &fixture.intermediate_crl_pem).unwrap();
        let mut tls = TlsConfig {
            client_auth: TlsClientAuthConfig {
                mode: TlsClientAuthMode::Required,
                ca_path: Some(ca_path),
                crl_path: Some(crl_path.clone()),
            },
            ..TlsConfig::default()
        };
        let certificate = CertificateDer::from(fixture.client_der);
        let intermediates = [CertificateDer::from(fixture.intermediate_der)];
        let verifier_without_root_crl = rustls_client_cert_verifier(&tls).unwrap().unwrap();
        assert!(
            verifier_without_root_crl
                .verify_client_cert(
                    &certificate,
                    &intermediates,
                    rustls::pki_types::UnixTime::now(),
                )
                .is_err()
        );

        std::fs::write(&crl_path, fixture.crl_bundle_pem).unwrap();
        tls.client_auth.crl_path = Some(crl_path);
        let verifier = rustls_client_cert_verifier(&tls).unwrap().unwrap();

        assert!(
            verifier
                .verify_client_cert(
                    &certificate,
                    &intermediates,
                    rustls::pki_types::UnixTime::now(),
                )
                .is_ok()
        );
    }

    #[test]
    fn client_auth_crl_rejects_expired_revocation_list() {
        let directory = crate::test_certificates::tls_test_directory().unwrap();
        let fixture = crate::test_certificates::revoked_client_certificate_fixture();
        let ca_path = directory.path().join("client-ca.pem");
        let crl_path = directory.path().join("expired-client.crl.pem");
        std::fs::write(&ca_path, fixture.ca_pem).unwrap();
        std::fs::write(&crl_path, fixture.expired_crl_pem).unwrap();
        let tls = TlsConfig {
            client_auth: TlsClientAuthConfig {
                mode: TlsClientAuthMode::Required,
                ca_path: Some(ca_path),
                crl_path: Some(crl_path),
            },
            ..TlsConfig::default()
        };
        let certificate = CertificateDer::from(fixture.client_der);
        let verifier = rustls_client_cert_verifier(&tls).unwrap().unwrap();

        assert!(
            verifier
                .verify_client_cert(&certificate, &[], rustls::pki_types::UnixTime::now())
                .is_err()
        );
    }
}
