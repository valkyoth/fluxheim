use std::collections::HashSet;
use std::net::SocketAddr;

use crc32fast::Hasher as Crc32Hasher;
use fluxheim_common::{FluxError, FluxResult};

use super::backend::BackendIdentity;

const NGINX_KETAMA_POINT_MULTIPLE: usize = 160;
const MAX_POINTS: usize = (u16::MAX as usize) * NGINX_KETAMA_POINT_MULTIPLE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct NginxKetamaPoint {
    pub(super) hash: u32,
    pub(super) backend_key: u64,
}

#[derive(Clone, Debug)]
pub(super) struct NginxKetamaTable {
    pub(super) points: Vec<NginxKetamaPoint>,
}

impl NginxKetamaTable {
    pub(super) fn from_backend_identities<'a, I, B>(backends: I) -> FluxResult<Self>
    where
        I: IntoIterator<Item = &'a B>,
        B: BackendIdentity + 'a,
    {
        let mut members = Vec::new();
        let mut total = 0usize;
        for backend in backends {
            let weight = backend.weight();
            if !(1..=crate::MAX_RUNTIME_BACKEND_WEIGHT).contains(&weight) {
                return Err(FluxError::InvalidInput("invalid Ketama backend weight"));
            }
            let count = weight
                .checked_mul(NGINX_KETAMA_POINT_MULTIPLE)
                .ok_or(FluxError::InvalidInput("Ketama point overflow"))?;
            total = total
                .checked_add(count)
                .filter(|n| *n <= MAX_POINTS)
                .ok_or(FluxError::InvalidInput("Ketama point limit exceeded"))?;
            let authority = backend.authority();
            let address = authority.parse::<SocketAddr>().map_err(|error| {
                FluxError::io(
                    "nginx-compatible consistent hash backend is not a socket address",
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, error),
                )
            })?;
            members.push((address, backend.key(), count));
        }
        let mut points = Vec::new();
        points
            .try_reserve_exact(total)
            .map_err(|_| FluxError::InvalidInput("Ketama ring allocation failed"))?;
        for (address, key, count) in members {
            push_nginx_ketama_points(&mut points, address, key, count);
        }
        if points.is_empty() {
            return Err(FluxError::InvalidInput(
                "nginx-compatible consistent hash requires at least one backend",
            ));
        }
        let point_count = points.len();
        points.sort_unstable_by_key(|point| point.hash);
        points.dedup_by(|left, right| left.hash == right.hash);
        let deduped_count = points.len();
        if deduped_count < point_count {
            log::warn!(
                target: "fluxheim::load_balancer",
                "nginx-compatible Ketama ring dropped {} duplicate continuum point(s); backend coverage is slightly reduced",
                point_count - deduped_count
            );
        }
        Ok(Self { points })
    }

    pub(super) fn backend_keys(&self, key: &[u8], max_iterations: usize) -> Vec<u64> {
        if self.points.is_empty() {
            return Vec::new();
        }
        let hash = crc32fast::hash(key);
        let start = match self.points.binary_search_by(|point| point.hash.cmp(&hash)) {
            Ok(index) => index,
            Err(index) if index == self.points.len() => 0,
            Err(index) => index,
        };
        let limit = max_iterations
            .max(1)
            .min(self.points.len())
            .min(fluxheim_config::config_proxy::MAX_PROXY_UPSTREAMS);
        let mut keys = Vec::new();
        let mut seen = HashSet::with_capacity(limit);
        for offset in 0..self.points.len() {
            if keys.len() >= limit {
                break;
            }
            let key = self.points[(start + offset) % self.points.len()].backend_key;
            if seen.insert(key) {
                keys.push(key);
            }
        }
        keys
    }
}

fn push_nginx_ketama_points(
    points: &mut Vec<NginxKetamaPoint>,
    address: SocketAddr,
    backend_key: u64,
    point_count: usize,
) {
    let mut base = Vec::new();
    base.extend_from_slice(address.ip().to_string().as_bytes());
    base.push(0);
    base.extend_from_slice(address.port().to_string().as_bytes());

    let mut previous_hash = 0u32;
    for _ in 0..point_count {
        let mut hasher = Crc32Hasher::new();
        hasher.update(&base);
        hasher.update(&previous_hash.to_le_bytes());
        let hash = hasher.finalize();
        points.push(NginxKetamaPoint { hash, backend_key });
        previous_hash = hash;
    }
}

#[test]
fn ring_rejects_invalid_or_excessive_weights_before_allocating_points() {
    let mut backend = crate::backend::FluxBackend::new_with_weight("127.0.0.1:80", 1000).unwrap();
    assert!(NginxKetamaTable::from_backend_identities(std::iter::repeat_n(&backend, 66)).is_err());
    backend.weight = usize::MAX;
    assert!(NginxKetamaTable::from_backend_identities([&backend]).is_err());
    backend.weight = 0;
    assert!(NginxKetamaTable::from_backend_identities([&backend]).is_err());
}
