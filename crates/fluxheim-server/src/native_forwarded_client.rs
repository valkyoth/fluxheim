use std::net::{IpAddr, SocketAddr};

use crate::{NativeHttp1Request, ProxyProtocolTrustedSource};

/// An identity decision for one dispatch. Keep the listener identity separate
/// from the raw socket peer (used for trust decisions and diagnostics).
pub(crate) struct ForwardedClient {
    pub(crate) address: Option<SocketAddr>,
    #[cfg(not(feature = "privacy-mode"))]
    pub(crate) trust_inbound: bool,
    #[cfg(not(feature = "privacy-mode"))]
    chain: Vec<IpAddr>,
    #[cfg(not(feature = "privacy-mode"))]
    peer: Option<IpAddr>,
}

fn canonical(mut address: SocketAddr) -> SocketAddr {
    address.set_ip(address.ip().to_canonical());
    address
}

impl ForwardedClient {
    pub(crate) fn resolve(
        request: &NativeHttp1Request,
        sources: &[ProxyProtocolTrustedSource],
    ) -> Option<Self> {
        let peer = request.peer_addr.map(canonical);
        let listener = request.effective_client_addr.map(canonical);
        #[cfg(feature = "privacy-mode")]
        {
            let _ = sources;
            Some(Self {
                address: listener.or(peer),
            })
        }
        #[cfg(not(feature = "privacy-mode"))]
        {
            let trusted = |ip| sources.iter().any(|source| source.contains(ip));
            let direct = peer.filter(|_| listener.is_none());
            let trust_inbound = direct.is_some_and(|peer| trusted(peer.ip()));
            let chain = if let Some(direct) = direct {
                let fields = request
                    .headers
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case("x-forwarded-for"))
                    .map(|(_, value)| value.as_str());
                fluxheim_headers::trusted_forwarded_chain(direct.ip(), fields, &trusted).ok()?
            } else {
                Vec::new()
            };
            Some(Self {
                address: listener
                    .or_else(|| chain.first().map(|ip| SocketAddr::new(*ip, 0)))
                    .or(peer),
                trust_inbound,
                chain,
                peer: peer.map(|peer| peer.ip()),
            })
        }
    }

    pub(crate) fn ip(&self) -> Option<IpAddr> {
        self.address.map(|address| address.ip())
    }

    pub(crate) fn bind(&self, request: &mut NativeHttp1Request) {
        // Privacy builds may evaluate the socket peer locally but must not
        // promote it into the metadata used by an outbound PROXY preamble.
        if !cfg!(feature = "privacy-mode") {
            request.effective_client_addr = self.address;
        }
    }

    #[cfg(not(feature = "privacy-mode"))]
    pub(crate) fn append_value(&self, client: IpAddr) -> String {
        use std::fmt::Write as _;
        let mut value = client.to_string();
        let mut last = client;
        for address in self.chain.iter().skip(1).copied().chain(self.peer) {
            if address != last {
                let _ = write!(value, ", {address}");
                last = address;
            }
        }
        value
    }
}
