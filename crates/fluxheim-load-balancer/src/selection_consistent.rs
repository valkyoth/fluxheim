use super::SelectedUpstream;
use super::backend::backend_container_snapshot;
use super::backend::{BackendContainer, BackendContainerSnapshot, RuntimeBackend as Backend};
use super::key::backend_key;
use super::policy::BackendSelectionPolicy;
use super::selection::{
    LoadBalancerSelectInputs, SelectionPass, priority_activation_satisfied, selection_passes,
};
use super::selection_candidate::{
    SelectionContext, backend_candidate_allowed, backend_candidate_allowed_read_only,
};
use super::selection_hash::{consistent_route_secret, fnv1a64_with_seed};
use super::selection_ketama::NginxKetamaTable;
use super::state::BackendConnectionCounters;

pub(super) fn select_consistent_hash(
    inner: &impl BackendContainer,
    inputs: LoadBalancerSelectInputs<'_>,
) -> Option<SelectedUpstream> {
    select_ranked(inner, inputs, None)
}

pub(super) fn select_nginx_consistent_hash(
    inner: &impl BackendContainer,
    table: &NginxKetamaTable,
    inputs: LoadBalancerSelectInputs<'_>,
) -> Option<SelectedUpstream> {
    let snapshot = backend_container_snapshot(inner);
    let context = SelectionContext {
        passive_health: inputs.passive_health,
        slow_start: inputs.slow_start,
        counters: inputs.counters,
        backend_policy: inputs.backend_policy,
    };
    for pass in selection_passes(inputs.backend_policy) {
        if !priority_activation_satisfied(&snapshot, context, pass) {
            continue;
        }
        for selected_key in
            table.backend_keys(inputs.key.unwrap_or_default(), inputs.max_iterations)
        {
            let Some(backend) = snapshot
                .backends()
                .iter()
                .find(|backend| backend_key(backend) == selected_key)
            else {
                continue;
            };
            if backend_candidate_allowed(&snapshot, backend, context, pass) {
                return Some(SelectedUpstream::new(backend.clone()));
            }
        }
    }
    None
}

pub(super) fn select_bounded_load_consistent(
    inner: &impl BackendContainer,
    factor_per_mille: u16,
    inputs: LoadBalancerSelectInputs<'_>,
) -> Option<SelectedUpstream> {
    select_ranked(inner, inputs, Some(factor_per_mille))
}

fn select_ranked(
    inner: &impl BackendContainer,
    inputs: LoadBalancerSelectInputs<'_>,
    factor: Option<u16>,
) -> Option<SelectedUpstream> {
    let snapshot = backend_container_snapshot(inner);
    let context = SelectionContext {
        passive_health: inputs.passive_health,
        slow_start: inputs.slow_start,
        counters: inputs.counters,
        backend_policy: inputs.backend_policy,
    };
    let candidates = consistent_hash_candidates(
        &snapshot,
        inputs.key.unwrap_or_default(),
        inputs.backend_policy,
    );
    for pass in selection_passes(inputs.backend_policy) {
        if !priority_activation_satisfied(&snapshot, context, pass) {
            continue;
        }
        let bound =
            factor.and_then(|factor| bounded_load_snapshot(&snapshot, context, pass, factor));
        // Retry unbounded only when the load ceiling excluded all candidates.
        for limit in bound.iter().map(Some).chain(std::iter::once(None)) {
            for (_, _, backend) in candidates.iter().take(inputs.max_iterations.max(1)) {
                if backend_candidate_allowed(&snapshot, backend, context, pass)
                    && limit.is_none_or(|bound| {
                        bounded_load_permits(
                            backend,
                            context.counters,
                            context.backend_policy,
                            bound,
                        )
                    })
                {
                    return Some(SelectedUpstream::new(backend.clone()));
                }
            }
        }
    }
    None
}

#[derive(Clone, Copy, Debug)]
struct BoundedLoadSnapshot {
    total_connections: usize,
    total_weight: usize,
    factor_per_mille: u16,
}

fn bounded_load_snapshot(
    snapshot: &BackendContainerSnapshot,
    context: SelectionContext<'_>,
    pass: SelectionPass,
    factor_per_mille: u16,
) -> Option<BoundedLoadSnapshot> {
    let mut total_connections = 0usize;
    let mut total_weight = 0usize;
    for backend in snapshot.backends().iter() {
        if !backend_candidate_allowed_read_only(snapshot, backend, context, pass) {
            continue;
        }
        total_connections = total_connections.saturating_add(context.counters.count(backend));
        total_weight =
            total_weight.saturating_add(context.backend_policy.effective_weight(backend));
    }
    (total_weight > 0 && total_connections > 0).then_some(BoundedLoadSnapshot {
        total_connections,
        total_weight,
        factor_per_mille,
    })
}

fn bounded_load_permits(
    backend: &Backend,
    counters: &BackendConnectionCounters,
    backend_policy: &BackendSelectionPolicy,
    bound: &BoundedLoadSnapshot,
) -> bool {
    let candidate_connections = counters.count(backend) as u128;
    let candidate_weight = backend_policy.effective_weight(backend) as u128;
    let left = candidate_connections
        .saturating_mul(bound.total_weight as u128)
        .saturating_mul(1000);
    let right = (bound.total_connections as u128)
        .saturating_mul(candidate_weight)
        .saturating_mul(u128::from(bound.factor_per_mille));
    left <= right
}

fn consistent_hash_candidates(
    snapshot: &BackendContainerSnapshot,
    key: &[u8],
    backend_policy: &BackendSelectionPolicy,
) -> Vec<(f64, u64, Backend)> {
    let key = fnv1a64_with_seed(key, consistent_route_secret());
    let mut candidates: Vec<_> = snapshot
        .backends()
        .iter()
        .cloned()
        .map(|backend| {
            let key_id = backend_key(&backend);
            (
                consistent_backend_score(key, key_id, backend_policy.effective_weight(&backend)),
                key_id,
                backend,
            )
        })
        .collect();
    candidates.sort_by(|left, right| {
        right
            .0
            .total_cmp(&left.0)
            .then_with(|| left.1.cmp(&right.1))
    });
    candidates
}

fn consistent_backend_score(key: u64, backend_key: u64, weight: usize) -> f64 {
    // Weighted rendezvous: one exponential sample per backend, independent
    // of weight. SplitMix64 finalization and a midpoint keep U strictly in (0,1).
    fn mix(mut hash: u64) -> u64 {
        hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        hash ^ (hash >> 31)
    }
    let hash = mix(key ^ mix(backend_key));
    let u = ((hash >> 12) as f64 + 0.5) / (1_u64 << 52) as f64;
    weight.max(1) as f64 / -u.ln()
}

#[test]
fn rendezvous_scores_are_finite_and_proportional() {
    assert!(consistent_backend_score(0, 0, 1000).is_finite());
    let wins = (0..10000)
        .filter(|&key| consistent_backend_score(key, 1, 3) > consistent_backend_score(key, 2, 1))
        .count();
    assert!((7200..7800).contains(&wins));
}
