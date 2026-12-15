//! Header aliases and inheritance between request-time policy scopes.
//! File fragments instead replace explicitly supplied lists and maps.
use std::collections::{BTreeMap, BTreeSet};

use crate::config_header::{HeaderOperationsConfig, HeaderValues};

pub fn combined_header_unset(
    unset: &[String],
    remove: &[String],
    operations_remove: &[String],
) -> Vec<String> {
    let mut combined = Vec::with_capacity(unset.len() + remove.len() + operations_remove.len());
    combined.extend(unset.iter().cloned());
    combined.extend(remove.iter().cloned());
    combined.extend(operations_remove.iter().cloned());
    combined
}

pub fn combined_header_set(
    set: &BTreeMap<String, String>,
    add: &BTreeMap<String, String>,
    operations_add: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut combined = set.clone();
    combined.extend(
        add.iter()
            .map(|(name, value)| (name.clone(), value.clone())),
    );
    combined.extend(
        operations_add
            .iter()
            .map(|(name, value)| (name.clone(), value.clone())),
    );
    combined
}

pub(crate) fn fold_header_aliases(
    unset: &mut Vec<String>,
    remove: &mut Vec<String>,
    set: &mut BTreeMap<String, String>,
    add: &mut BTreeMap<String, String>,
    operations: &mut HeaderOperationsConfig,
) {
    unset.append(remove);
    unset.append(&mut operations.remove);
    set.append(add);
    set.append(&mut operations.add);
}

pub fn merge_header_mutations(
    unset: &mut Vec<String>,
    set: &mut BTreeMap<String, String>,
    append: &mut BTreeMap<String, HeaderValues>,
    overlay_unset: &[String],
    overlay_set: &BTreeMap<String, String>,
    overlay_append: &BTreeMap<String, HeaderValues>,
) {
    // Both removal and replacement start a new value list. Apply this reset
    // only to inherited entries, before adding this scope's explicit appends.
    let reset: BTreeSet<_> = overlay_unset
        .iter()
        .chain(overlay_set.keys())
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let mut removed = BTreeSet::new();
    for name in unset.iter_mut() {
        name.make_ascii_lowercase();
    }
    unset.retain(|name| !reset.contains(name) && removed.insert(name.clone()));
    unset.extend(
        overlay_unset
            .iter()
            .map(|name| name.to_ascii_lowercase())
            .filter(|name| removed.insert(name.clone())),
    );
    retain_inherited(set, &reset);
    retain_inherited(append, &reset);
    for (name, value) in overlay_set {
        set.insert(name.to_ascii_lowercase(), value.clone());
    }
    for (name, values) in overlay_append {
        append
            .entry(name.to_ascii_lowercase())
            .and_modify(|existing| existing.extend(values))
            .or_insert_with(|| values.clone());
    }
}

fn retain_inherited<V>(map: &mut BTreeMap<String, V>, reset: &BTreeSet<String>) {
    *map = std::mem::take(map)
        .into_iter()
        .filter_map(|(mut name, value)| {
            name.make_ascii_lowercase();
            (!reset.contains(&name)).then_some((name, value))
        })
        .collect();
}
