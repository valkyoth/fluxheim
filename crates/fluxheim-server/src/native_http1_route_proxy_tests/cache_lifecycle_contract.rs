use std::time::Duration;

use crate::{
    DownstreamHttp1Policy, NativeHttp1Handler, NativeHttp1HostRouter, NativeHttp1ReloadableRouter,
    NativeHttp1Response, NativeRequestBodyBudget,
};

use super::{
    native_proxy_storage_bin_cache_config, route_test_request, upstream_raw_response_sequence,
};

const ORIGIN_RESPONSE: &str = "HTTP/1.1 200 OK\r\ncontent-type: image/png\r\ncache-control: max-age=120\r\ncontent-length: 4\r\n\r\nbody";

#[tokio::test]
async fn origin_cutover_isolates_warm_entries_late_fills_and_restart() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    for backend in [
        fluxheim_config::CacheDiskBackend::Filesystem,
        fluxheim_config::CacheDiskBackend::StorageBin,
    ] {
        for memory in [false, true] {
            let root = crate::native_http1_cache::private_test_root();
            let old_root = root.path().canonicalize().unwrap().join("old");
            let fresh_root = root.path().canonicalize().unwrap().join("new");
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_a = listener.local_addr().unwrap();
            let (entered, ready) = tokio::sync::oneshot::channel();
            let (release, resume) = tokio::sync::oneshot::channel();
            let origin_task = tokio::spawn(async move {
                let mut entered = Some(entered);
                let mut resume = Some(resume);
                for delayed in [false, true] {
                    let (mut stream, _) =
                        tokio::time::timeout(Duration::from_secs(5), listener.accept())
                            .await
                            .unwrap()
                            .unwrap();
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        assert!(head.len() < 16 * 1024);
                        head.push(
                            tokio::time::timeout(Duration::from_secs(5), stream.read_u8())
                                .await
                                .unwrap()
                                .unwrap(),
                        );
                    }
                    if delayed {
                        entered.take().unwrap().send(()).unwrap();
                        tokio::time::timeout(Duration::from_secs(5), resume.take().unwrap())
                            .await
                            .unwrap()
                            .unwrap();
                    }
                    stream.write_all(ORIGIN_RESPONSE.as_bytes()).await.unwrap();
                }
            });
            const NEW_RESPONSE: &str = "HTTP/1.1 200 OK\r\ncontent-type: image/png\r\ncache-control: max-age=120\r\ncontent-length: 4\r\n\r\nnew!";
            let origin_b = upstream_raw_response_sequence(&[
                ("/asset.png", NEW_RESPONSE),
                ("/late.png", NEW_RESPONSE),
                ("/asset.png", NEW_RESPONSE),
                ("/late.png", NEW_RESPONSE),
            ])
            .await;
            let mut baseline = config(&old_root, origin_a);
            baseline.cache.disk.backend = backend;
            baseline.cache.memory.enabled = memory;
            let (router, reloader) = reloadable(&baseline);
            assert_eq!(cache_status(&get(&router).await), Some("MISS"));
            assert_eq!(cache_status(&get(&router).await), Some("HIT"));
            let pinned = router.pin_request_handler().unwrap();
            let pending =
                tokio::spawn(async move { pinned.handle(route_test_request("/late.png")).await });
            tokio::time::timeout(Duration::from_secs(5), ready)
                .await
                .unwrap()
                .unwrap();
            let mut candidate = baseline.clone();
            candidate.proxy.upstream = Some(origin_b.to_string());
            assert!(reloader.reload_from_config(&candidate).is_err());
            assert_eq!(cache_status(&get(&router).await), Some("HIT"));
            candidate.cache.disk.path = Some(fresh_root);
            reloader.reload_from_config(&candidate).unwrap();
            release.send(()).unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), pending)
                    .await
                    .unwrap()
                    .unwrap()
                    .body(),
                b"body"
            );
            origin_task.await.unwrap();
            let report = reloader.cache_report();
            let scope = report.scope("root", None).unwrap();
            assert_eq!(scope.memory, Default::default());
            assert_eq!(scope.disk, Default::default());
            assert_eq!(scope.occupancy.memory_entries, 0);
            assert_eq!(scope.occupancy.disk_entries, 0);
            for path in ["/asset.png", "/late.png"] {
                let response = router.handle(route_test_request(path)).await;
                assert_eq!(response.body(), b"new!");
                assert_eq!(cache_status(&response), Some("MISS"));
                assert_eq!(
                    cache_status(&router.handle(route_test_request(path)).await),
                    Some("HIT")
                );
            }
            drop(reloader);
            drop(router);
            candidate.cache.disk.path = Some(old_root);
            let restarted =
                NativeHttp1HostRouter::from_config(&candidate, DownstreamHttp1Policy::default(), 0)
                    .unwrap();
            for path in ["/asset.png", "/late.png"] {
                let response = restarted.handle(route_test_request(path)).await;
                assert_eq!(response.body(), b"new!");
                assert_eq!(cache_status(&response), Some("MISS"));
                assert_eq!(
                    cache_status(&restarted.handle(route_test_request(path)).await),
                    Some("HIT")
                );
            }
        }
    }
}

fn config(root: &std::path::Path, upstream: std::net::SocketAddr) -> fluxheim_config::Config {
    let mut config = fluxheim_config::Config::default();
    config.proxy.upstream = Some(upstream.to_string());
    config.proxy.upstream_tls = false;
    config.cache = native_proxy_storage_bin_cache_config(root.to_path_buf());
    config
}

fn reloadable(
    config: &fluxheim_config::Config,
) -> (
    NativeHttp1ReloadableRouter,
    crate::NativeHttp1RouterReloadHandle,
) {
    let policy = DownstreamHttp1Policy::default();
    let initial = NativeHttp1HostRouter::from_config(config, policy, 0).unwrap();
    NativeHttp1ReloadableRouter::new(
        initial,
        policy,
        0,
        false,
        NativeRequestBodyBudget::new(1024 * 1024),
    )
}

async fn get(handler: &(impl NativeHttp1Handler + ?Sized)) -> NativeHttp1Response {
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        handler.handle(route_test_request("/asset.png")),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.body(), b"body");
    response
}

fn cache_status(response: &NativeHttp1Response) -> Option<&str> {
    response.headers().iter().find_map(|(name, value)| {
        name.eq_ignore_ascii_case("x-cache-status")
            .then_some(value.as_str())
    })
}

#[tokio::test]
async fn root_memory_reset_and_reload_count_only_the_serving_generation() {
    let origin = upstream_raw_response_sequence(&[
        ("/asset.png", ORIGIN_RESPONSE),
        ("/asset.png", ORIGIN_RESPONSE),
    ])
    .await;
    let mut baseline = fluxheim_config::Config::default();
    baseline.proxy.upstream = Some(origin.to_string());
    baseline.proxy.upstream_tls = false;
    baseline.cache = super::native_proxy_memory_cache_config();
    let (router, reloader) = reloadable(&baseline);
    assert_eq!(cache_status(&get(&router).await), Some("MISS"));
    let old = router.pin_request_handler().unwrap();
    reloader.reload_from_config(&baseline).unwrap();
    assert_eq!(cache_status(&get(old.as_ref()).await), Some("HIT"));
    let report = reloader.cache_report();
    let root = report.scope("root", None).unwrap();
    assert_eq!(root.occupancy.memory_entries, 0);
    assert_eq!(root.memory, Default::default());
    assert_eq!(cache_status(&get(&router).await), Some("MISS"));
    assert_eq!(cache_status(&get(&router).await), Some("HIT"));
    let report = reloader.cache_report();
    let root = report.scope("root", None).unwrap();
    assert_eq!(
        (root.memory.misses, root.memory.hits, root.memory.stores),
        (1, 1, 1)
    );
    reloader.reset_cache_activity();
    assert_eq!(cache_status(&get(old.as_ref()).await), Some("HIT"));
    let report = reloader.cache_report();
    let root = report.scope("root", None).unwrap();
    assert_eq!(root.memory, Default::default());
    assert_eq!(root.occupancy.memory_entries, 1);
    assert_eq!(cache_status(&get(&router).await), Some("HIT"));
    assert_eq!(
        reloader
            .cache_report()
            .scope("root", None)
            .unwrap()
            .memory
            .hits,
        1
    );
}

#[tokio::test]
async fn named_scope_reload_and_late_failure_preserve_disk_and_release_cancelled_pins() {
    for route_scope in [false, true] {
        for backend in [
            fluxheim_config::CacheDiskBackend::Filesystem,
            fluxheim_config::CacheDiskBackend::StorageBin,
        ] {
            let root = crate::native_http1_cache::private_test_root();
            let origin = upstream_raw_response_sequence(&[("/asset.png", ORIGIN_RESPONSE)]).await;
            let mut baseline = config(&root.path().canonicalize().unwrap(), origin);
            baseline.cache.disk.backend = backend;
            let mut vhost = super::native_route_proxy_test_vhost();
            if route_scope {
                let mut route = super::native_route_proxy_test_route();
                route.path_exact = Some("/asset.png".into());
                route.redirect = None;
                route.proxy = Some(baseline.proxy.clone());
                route.cache = Some(baseline.cache.clone());
                vhost.routes.push(route);
            } else {
                vhost.proxy = baseline.proxy.clone();
                vhost.cache = baseline.cache.clone();
            }
            baseline.vhosts.push(vhost);
            let (router, reloader) = reloadable(&baseline);
            assert_eq!(cache_status(&get(&router).await), Some("MISS"));
            let retained = router.pin_request_handler().unwrap();
            reloader.reload_from_config(&baseline).unwrap();
            let route = route_scope.then_some("route");
            let report = reloader.cache_report();
            let scope = report.scope("route.test", route).unwrap();
            assert_eq!(scope.occupancy.disk_entries, 1);
            assert_eq!(scope.disk, Default::default());
            assert_eq!(cache_status(&get(retained.as_ref()).await), Some("HIT"));
            assert_eq!(
                reloader
                    .cache_report()
                    .scope("route.test", route)
                    .unwrap()
                    .disk
                    .hits,
                0
            );
            drop(retained);
            let mut invalid = baseline.clone();
            invalid.server.default_vhost = Some("missing".into());
            assert!(reloader.reload_from_config(&invalid).is_err());
            assert_eq!(cache_status(&get(&router).await), Some("HIT"));
            assert_eq!(
                reloader
                    .cache_report()
                    .scope("route.test", route)
                    .unwrap()
                    .disk
                    .hits,
                1
            );
            reloader.reset_cache_activity();
            let report = reloader.cache_report();
            let scope = report.scope("route.test", route).unwrap();
            assert_eq!(scope.occupancy.disk_entries, 1);
            assert_eq!(scope.disk, Default::default());
            let pin = router.pin_request_handler().unwrap();
            let (started, ready) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                let _pin = pin;
                started.send(()).unwrap();
                std::future::pending::<()>().await;
            });
            ready.await.unwrap();
            drop(reloader);
            drop(router);
            if backend == fluxheim_config::CacheDiskBackend::StorageBin {
                assert!(
                    crate::native_http1_cache::NativeDiskCache::try_from_config(&baseline.cache)
                        .is_err()
                );
            }
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            let restarted =
                NativeHttp1HostRouter::from_config(&baseline, DownstreamHttp1Policy::default(), 0)
                    .unwrap();
            assert_eq!(cache_status(&get(&restarted).await), Some("HIT"));
        }
    }
}

#[tokio::test]
async fn disk_reload_reuses_allocator_preserves_pins_and_rejects_incompatible_candidates() {
    for backend in [
        fluxheim_config::CacheDiskBackend::Filesystem,
        fluxheim_config::CacheDiskBackend::StorageBin,
    ] {
        for memory in [false, true] {
            let root = crate::native_http1_cache::private_test_root();
            let upstream = upstream_raw_response_sequence(&[("/asset.png", ORIGIN_RESPONSE)]).await;
            let mut baseline = config(&root.path().canonicalize().unwrap(), upstream);
            baseline.cache.disk.backend = backend;
            baseline.cache.memory.enabled = memory;
            let (router, reloader) = reloadable(&baseline);
            assert_eq!(cache_status(&get(&router).await), Some("MISS"));
            assert_eq!(cache_status(&get(&router).await), Some("HIT"));
            let pinned = router.pin_request_handler().unwrap();
            let mut candidate = baseline.clone();
            candidate.cache.status_reason_header = Some("x-new-cache-reason".to_owned());
            assert_eq!(
                fluxheim_config::reload::classify_reload(&baseline, &candidate),
                fluxheim_config::reload::ReloadImpact::Snapshot
            );
            reloader.reload_from_config(&candidate).unwrap();
            assert_eq!(cache_status(&get(&router).await), Some("HIT"));
            assert_eq!(cache_status(&get(pinned.as_ref()).await), Some("HIT"));
            let mut incompatible = candidate.clone();
            incompatible.cache.disk.max_size_bytes =
                fluxheim_config::ByteSize::from_bytes(2 * 1024 * 1024);
            assert!(reloader.reload_from_config(&incompatible).is_err());
            assert_eq!(cache_status(&get(&router).await), Some("HIT"));
            // Rollback reuses the same disk state instead of opening another allocator.
            reloader.reload_from_config(&baseline).unwrap();
            assert_eq!(cache_status(&get(&router).await), Some("HIT"));
            drop(reloader);
            drop(router);
            assert_eq!(cache_status(&get(pinned.as_ref()).await), Some("HIT"));
            drop(pinned);
            let restarted =
                NativeHttp1HostRouter::from_config(&candidate, DownstreamHttp1Policy::default(), 0)
                    .unwrap();
            assert_eq!(cache_status(&get(&restarted).await), Some("HIT"));
        }
    }
}

#[tokio::test]
async fn manifest_mismatch_rejects_disk_only_and_tiered_router_without_rewriting_layout() {
    for memory in [false, true] {
        let root = crate::native_http1_cache::private_test_root();
        let upstream = upstream_raw_response_sequence(&[("/asset.png", ORIGIN_RESPONSE)]).await;
        let mut baseline = config(&root.path().canonicalize().unwrap(), upstream);
        baseline.cache.memory.enabled = memory;
        let handler =
            NativeHttp1HostRouter::from_config(&baseline, DownstreamHttp1Policy::default(), 0)
                .unwrap();
        drop(handler);
        let manifest_path = root.path().join(".fluxheim-storage-bin-v1");
        let manifest = std::fs::read(&manifest_path).unwrap();
        let mut candidate = baseline;
        candidate.cache.disk.storage_bin.max_open_bins += 1;
        assert!(
            NativeHttp1HostRouter::from_config(&candidate, DownstreamHttp1Policy::default(), 0)
                .is_err()
        );
        assert_eq!(std::fs::read(manifest_path).unwrap(), manifest);
    }
}

#[test]
fn missing_encryption_key_and_unusable_roots_reject_all_required_disk_tiers() {
    for backend in [
        fluxheim_config::CacheDiskBackend::Filesystem,
        fluxheim_config::CacheDiskBackend::StorageBin,
    ] {
        for memory in [false, true] {
            let root = crate::native_http1_cache::private_test_root();
            let root = root.path().canonicalize().unwrap();
            let mut candidate = config(&root.join("cache"), "127.0.0.1:9".parse().unwrap());
            candidate.cache.disk.backend = backend;
            candidate.cache.memory.enabled = memory;
            candidate.cache.disk.encryption.enabled = true;
            candidate.cache.disk.encryption.key_file = Some(root.join("missing.key"));
            assert!(
                NativeHttp1HostRouter::from_config(&candidate, DownstreamHttp1Policy::default(), 0)
                    .is_err()
            );
            candidate.cache.disk.encryption.enabled = false;
            let blocked = root.join("not-a-directory");
            std::fs::write(&blocked, b"untouched").unwrap();
            candidate.cache.disk.path = Some(blocked.clone());
            assert!(
                NativeHttp1HostRouter::from_config(&candidate, DownstreamHttp1Policy::default(), 0)
                    .is_err()
            );
            assert_eq!(std::fs::read(blocked).unwrap(), b"untouched");
        }
    }
}

#[test]
fn corrupt_bin_index_and_external_allocator_reject_router_initialization() {
    for memory in [false, true] {
        let root = crate::native_http1_cache::private_test_root();
        let mut candidate = config(
            &root.path().canonicalize().unwrap(),
            "127.0.0.1:9".parse().unwrap(),
        );
        candidate.cache.memory.enabled = memory;
        let independent =
            crate::native_http1_cache::NativeDiskCache::try_from_config(&candidate.cache)
                .unwrap()
                .unwrap();
        assert!(
            NativeHttp1HostRouter::from_config(&candidate, DownstreamHttp1Policy::default(), 0)
                .is_err()
        );
        drop(independent);
        let index = root.path().join(".fluxheim-storage-bin-index-v1");
        std::fs::write(&index, b"invalid index; must not be overwritten").unwrap();
        assert!(
            NativeHttp1HostRouter::from_config(&candidate, DownstreamHttp1Policy::default(), 0)
                .is_err()
        );
        assert_eq!(
            std::fs::read(index).unwrap(),
            b"invalid index; must not be overwritten"
        );
    }
}

#[tokio::test]
async fn encrypted_reload_requires_restart_and_preserves_active_cache_and_key_state() {
    for backend in [
        fluxheim_config::CacheDiskBackend::Filesystem,
        fluxheim_config::CacheDiskBackend::StorageBin,
    ] {
        for memory in [false, true] {
            let root = crate::native_http1_cache::private_test_root();
            let path = root.path().canonicalize().unwrap();
            let key = path.join("key");
            super::write_native_proxy_cache_secret(
                &key,
                b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            );
            let upstream = upstream_raw_response_sequence(&[("/asset.png", ORIGIN_RESPONSE)]).await;
            let mut baseline = config(&path.join("cache"), upstream);
            baseline.cache.disk.backend = backend;
            baseline.cache.memory.enabled = memory;
            baseline.cache.disk.encryption.enabled = true;
            baseline.cache.disk.encryption.key_file = Some(key);
            let (router, reloader) = reloadable(&baseline);
            assert_eq!(cache_status(&get(&router).await), Some("MISS"));
            let key_state = path.join("cache/.fluxheim-encryption-key-v1");
            let before = std::fs::read(&key_state).unwrap();
            for candidate in [baseline.clone(), {
                let mut changed = baseline.clone();
                changed.cache.disk.encryption.enabled = false;
                changed
            }] {
                assert!(reloader.reload_from_config(&candidate).is_err());
                assert_eq!(cache_status(&get(&router).await), Some("HIT"));
                assert_eq!(std::fs::read(&key_state).unwrap(), before);
            }
            drop(reloader);
            drop(router);
            let restarted =
                NativeHttp1HostRouter::from_config(&baseline, DownstreamHttp1Policy::default(), 0)
                    .unwrap();
            assert_eq!(cache_status(&get(&restarted).await), Some("HIT"));
        }
    }
}
