use crate::HeaderValues;
use crate::config_header::{
    HeaderPolicyConfig, MAX_HEADER_APPEND_VALUES, MAX_HEADER_MUTATION_NAMES,
    VhostHeaderPolicyConfig,
};

#[test]
fn scoped_operations_reset_inherited_set_and_append_for_either_direction() {
    for kind in ["request", "response"] {
        for parent_alias in ["set", "add", "operations.add"] {
            let input = format!(
                r#"
                [{kind}.{parent_alias}]
                X-Name = "parent"
                [{kind}.append]
                x-name = "parent-extra"
                Other = "kept"
            "#
            );
            for parent_at_vhost in [false, true] {
                let base: HeaderPolicyConfig = if parent_at_vhost {
                    HeaderPolicyConfig::default()
                        .with_vhost_overlay(&toml::from_str(&input).unwrap())
                } else {
                    toml::from_str(&input).unwrap()
                };
                base.validate().unwrap();
                for operation in [
                    "set",
                    "add",
                    "operations.add",
                    "remove",
                    "unset",
                    "operations.remove",
                    "append",
                ] {
                    for key in ["X-NAME", "x-name"] {
                        let remove = operation.ends_with("remove") || operation == "unset";
                        let declaration = if remove {
                            format!(r#"{kind}.{operation} = ["{key}"]"#)
                        } else {
                            format!(r#"{kind}.{operation}.{key} = "child""#)
                        };
                        let child: VhostHeaderPolicyConfig = toml::from_str(&declaration).unwrap();
                        let result = base.with_vhost_overlay(&child);
                        result.validate().unwrap();
                        let (unset, set, append) = if kind == "request" {
                            (
                                result.request.effective_unset(),
                                result.request.effective_set(),
                                result.request.append,
                            )
                        } else {
                            (
                                result.response.effective_unset(),
                                result.response.effective_set(),
                                result.response.append,
                            )
                        };
                        assert_eq!(append["other"], HeaderValues::One("kept".into()));
                        assert_eq!(unset.iter().any(|key| key == "x-name"), remove);
                        if operation == "append" {
                            assert_eq!(set["x-name"], "parent");
                            assert_eq!(
                                append["x-name"].iter().collect::<Vec<_>>(),
                                ["parent-extra", "child"]
                            );
                        } else {
                            assert!(!append.contains_key("x-name"));
                            assert_eq!(
                                set.get("x-name").map(String::as_str),
                                (!remove).then_some("child")
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn within_scope_order_preserves_explicit_append_and_multi_value_cookies() {
    let child: VhostHeaderPolicyConfig = toml::from_str(
        r#"
        [response]
        remove = ["Set-Cookie"]
        [response.set]
        SET-COOKIE = "a=1"
        [response.append]
        Set-Cookie = ["b=2", "c=3"]
    "#,
    )
    .unwrap();
    child.validate().unwrap();
    let result = HeaderPolicyConfig::default().with_vhost_overlay(&child);
    result.validate().unwrap();
    assert_eq!(result.response.effective_set()["set-cookie"], "a=1");
    assert_eq!(
        result.response.append["set-cookie"]
            .iter()
            .collect::<Vec<_>>(),
        ["b=2", "c=3"]
    );
}

#[test]
fn case_aliases_cannot_duplicate_single_scope_keys_or_exceed_merged_budgets() {
    for name in ["request", "response"] {
        for op in ["set", "add", "operations.add", "append"] {
            let input = format!("{name}.{op}.X = \"one\"\n{name}.{op}.x = \"two\"");
            assert!(
                toml::from_str::<HeaderPolicyConfig>(&input)
                    .unwrap()
                    .validate()
                    .is_err()
            );
            assert!(
                toml::from_str::<VhostHeaderPolicyConfig>(&input)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
    }
    let mut parent = HeaderPolicyConfig::default();
    let mut child = VhostHeaderPolicyConfig::default();
    parent.request.append.insert(
        "X-Name".into(),
        HeaderValues::Many(vec!["v".into(); MAX_HEADER_APPEND_VALUES]),
    );
    child
        .request
        .append
        .insert("x-name".into(), HeaderValues::One("extra".into()));
    assert!(parent.with_vhost_overlay(&child).validate().is_err());
    child.request.remove.push("X-NAME".to_owned());
    parent.with_vhost_overlay(&child).validate().unwrap();
    for index in 0..MAX_HEADER_MUTATION_NAMES {
        parent
            .response
            .add
            .insert(format!("key-{index}"), "value".into());
    }
    child
        .response
        .operations
        .add
        .insert("extra".into(), "v".into());
    assert!(parent.with_vhost_overlay(&child).validate().is_err());
    child.response.remove.push("KEY-0".into());
    parent.with_vhost_overlay(&child).validate().unwrap();
}

#[test]
fn singleton_fields_require_replacement_not_append() {
    for field in [
        "request.append.Authorization",
        "request.append.HOST",
        "response.append.X-Frame-Options",
        "response.append.strict-transport-security",
        "response.append.X-Content-Type-Options",
        "response.append.Access-Control-Allow-Origin",
    ] {
        let config: HeaderPolicyConfig = toml::from_str(&format!("{field} = \"value\"")).unwrap();
        assert!(config.validate().is_err(), "{field}");
    }
}
