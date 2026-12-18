use super::backend::{BackendIdentity, RuntimeBackend as Backend};

pub(super) fn weighted_index(backends: &[Backend], draw: usize) -> Option<usize> {
    let total = backends
        .iter()
        .try_fold(0usize, |n, b| n.checked_add(b.weight().max(1)))?;
    let mut slot = draw.checked_rem(total)?;
    for (index, backend) in backends.iter().enumerate() {
        let weight = backend.weight().max(1);
        if slot < weight {
            return Some(index);
        }
        slot -= weight;
    }
    None
}

#[test]
fn weighted_slots_preserve_order_without_expanding_weights() {
    let backends = [
        Backend::new_with_weight("127.0.0.1:80", 1000).unwrap(),
        Backend::new_with_weight("127.0.0.1:81", 1).unwrap(),
    ];
    assert_eq!(weighted_index(&[], 0), None);
    assert_eq!(weighted_index(&backends, 999), Some(0));
    assert_eq!(weighted_index(&backends, 1000), Some(1));
    assert_eq!(weighted_index(&backends, 1001), Some(0));
}
