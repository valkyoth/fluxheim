use super::{WasmPluginPhase, config, parse};

#[test]
fn documented_wasm_deployment_template_validates() {
    let guide = include_str!("../../../docs/guides/wasm-extensibility.md");
    let section = guide.split("### Access-Denial Example").nth(1).unwrap();
    let template = section.split("```toml\n").nth(1).unwrap();
    let config = parse(template.split("```").next().unwrap());
    config.validate().unwrap();
    assert_eq!(config.wasm.attachments[0].vhost, "app");
    assert_eq!(config.wasm.attachments[0].route.as_deref(), Some("admin"));
    assert_eq!(config.wasm.default_admission.max_concurrent_executions, 8);
}

#[test]
fn documented_full_wasm_override_preserves_intended_values() {
    let guide = include_str!("../../../docs/guides/wasm-extensibility.md");
    let section = guide.split("## Limits And Admission").nth(1).unwrap();
    let fragment = section.split("```toml\n").nth(1).unwrap();
    let fragment = fragment.split("```").next().unwrap().replace(
        "[wasm.attachments.admission]",
        "[[wasm.attachments]]\nplugin = \"headers\"\nvhost = \"app\"\n[wasm.attachments.admission]",
    );
    let config = config(&fragment);
    config.validate().unwrap();
    let limits = config.wasm.plugin_manifests().unwrap()[0].limits;
    assert_eq!(limits.fuel, 1000);
    assert_eq!(limits.max_memory_bytes, 1024 * 1024);
    assert_eq!(limits.timeout.as_millis(), 10);
    assert_eq!(
        config.wasm.plugins[0]
            .effective_admission(config.wasm.default_admission)
            .unwrap()
            .max_concurrent_executions,
        2
    );
    assert_eq!(
        config.wasm.attachments[0]
            .effective_admission(config.wasm.default_admission)
            .unwrap()
            .max_concurrent_executions,
        1
    );
}

#[test]
fn documented_partial_wasm_override_preserves_parent_values() {
    let guide = include_str!("../../../docs/guides/wasm-extensibility.md");
    let section = guide.split("## Limits And Admission").nth(1).unwrap();
    let fragment = section
        .split("```toml\n")
        .nth(2)
        .unwrap()
        .split("```")
        .next()
        .unwrap();
    let config = config(fragment);
    config.validate().unwrap();
    let plugin = &config.wasm.plugins[0];
    let limits = plugin.effective_limits(config.wasm.default_limits).unwrap();
    assert_eq!(limits.fuel, 1000);
    assert_eq!(limits.max_memory_bytes.as_u64(), 1024 * 1024);
    assert_eq!(limits.timeout_ms, 10);
    let admission = plugin
        .effective_admission(config.wasm.default_admission)
        .unwrap();
    assert_eq!(admission.max_concurrent_executions, 1);
    assert_eq!(admission.queue_limit, 2);
}

#[test]
fn documented_http_only_wasm_fragment_validates_with_its_complete_example() {
    let guide = include_str!("../../../docs/guides/wasm-extensibility.md");
    let fragment = guide.split("```toml\n").nth(1).unwrap();
    let fragment: toml::Value = toml::from_str(fragment.split("```").next().unwrap()).unwrap();
    let mut config = parse(include_str!(
        "../../../examples/wasm/openresty-header-policy.toml"
    ));
    config.vhosts[0].routes[0].proxy = Some(
        fragment["vhosts"]["routes"]["proxy"]
            .clone()
            .try_into()
            .unwrap(),
    );
    config.wasm.attachments = fragment["wasm"]["attachments"].clone().try_into().unwrap();
    config.validate().unwrap();
    config.vhosts[0].routes[0].proxy.as_mut().unwrap().websocket = true;
    assert!(matches!(
        config.validate(),
        Err(crate::ConfigError::InvalidWasmPolicy {
            field: "phases",
            ..
        })
    ));
}

#[test]
fn documented_route_access_attachments_validate() {
    let access = include_str!("../../../docs/guides/wasm-extensibility.md");
    let socket = include_str!("../../../docs/guides/websocket.md");
    for (guide, section, route, plugin, upgrade) in [
        (
            access,
            "## Access Across Routes",
            "protected",
            "site_access",
            false,
        ),
        (
            socket,
            "## Wasm Handshake Policy",
            "socket",
            "socket_access",
            true,
        ),
    ] {
        let text = guide
            .split(section)
            .nth(1)
            .unwrap()
            .split("```toml\n")
            .nth(1)
            .unwrap();
        let fragment: toml::Value = toml::from_str(text.split("```").next().unwrap()).unwrap();
        let mut cfg = parse(include_str!(
            "../../../examples/wasm/irules-access-policy.toml"
        ));
        cfg.wasm.plugins[0].name = plugin.into();
        cfg.wasm.attachments = fragment["wasm"]["attachments"].clone().try_into().unwrap();
        cfg.vhosts[0].name = "app".into();
        let target = &mut cfg.vhosts[0].routes[0];
        target.name = route.into();
        target.proxy.as_mut().unwrap().websocket = upgrade;
        cfg.validate().unwrap();
        let attachment = &cfg.wasm.attachments[0];
        assert_eq!(attachment.route.as_deref(), Some(route));
        assert_eq!(attachment.phases, [WasmPluginPhase::AccessDecision]);
    }
}
