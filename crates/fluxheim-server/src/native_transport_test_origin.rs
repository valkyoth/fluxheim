use crate::native_http1_proxy_tls_tests::NativeTlsFixture;

#[cfg(feature = "tls-rustls-backend")]
pub(super) use tokio_rustls::TlsAcceptor;

#[cfg(feature = "tls-rustls-backend")]
pub(super) fn acceptor(fixture: &NativeTlsFixture, alpn: &[u8]) -> TlsAcceptor {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certs = CertificateDer::pem_slice_iter(fixture.chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(fixture.key_pem.as_bytes()).unwrap();
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    tls.alpn_protocols = vec![alpn.to_vec()];
    TlsAcceptor::from(std::sync::Arc::new(tls))
}

#[cfg(not(feature = "tls-rustls-backend"))]
pub(super) struct TlsAcceptor(openssl::ssl::SslAcceptor);

#[cfg(not(feature = "tls-rustls-backend"))]
impl TlsAcceptor {
    pub(super) async fn accept(
        &self,
        tcp: tokio::net::TcpStream,
    ) -> Result<tokio_openssl::SslStream<tokio::net::TcpStream>, openssl::ssl::Error> {
        let ssl = openssl::ssl::Ssl::new(self.0.context())?;
        let mut stream = tokio_openssl::SslStream::new(ssl, tcp)?;
        std::pin::Pin::new(&mut stream).accept().await?;
        Ok(stream)
    }
}

#[cfg(not(feature = "tls-rustls-backend"))]
pub(super) fn acceptor(fixture: &NativeTlsFixture, alpn: &[u8]) -> TlsAcceptor {
    use openssl::{
        pkey::PKey,
        ssl::{AlpnError, SslAcceptor, SslMethod, select_next_proto},
        x509::X509,
    };
    let protocols: &'static [u8] = match alpn {
        b"h2" => b"\x02h2",
        b"http/1.1" => b"\x08http/1.1",
        _ => panic!("unexpected test ALPN"),
    };
    let mut tls = SslAcceptor::mozilla_intermediate(SslMethod::tls_server()).unwrap();
    let chain = X509::stack_from_pem(fixture.chain_pem.as_bytes()).unwrap();
    let (leaf, intermediates) = chain.split_first().unwrap();
    tls.set_certificate(leaf).unwrap();
    for certificate in intermediates {
        tls.add_extra_chain_cert(certificate.clone()).unwrap();
    }
    tls.set_private_key(&PKey::private_key_from_pem(fixture.key_pem.as_bytes()).unwrap())
        .unwrap();
    tls.set_alpn_select_callback(move |_, offered| {
        select_next_proto(protocols, offered).ok_or(AlpnError::ALERT_FATAL)
    });
    TlsAcceptor(tls.build())
}
