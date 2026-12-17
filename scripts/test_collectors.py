#!/usr/bin/env python3
"""Fail-closed fixture/contract tests; live backends are a separate required gate."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import collector_configs
import collector_files
import collector_lifecycle
import collector_logs
import collector_signoz
import collector_stack as stack
import generate_observability_dashboards as dashboards
import smoke_collectors


class CollectorTests(unittest.TestCase):
    def test_unapproved_output_is_rejected_before_mkdir_or_container_access(self):
        with patch.object(os.sys, "argv", ["smoke", "--image", "test", "--output", "/tmp-escape/proof"]), \
                patch.object(Path, "mkdir") as mkdir, patch.object(stack.Stack, "candidate") as candidate:
            with self.assertRaises(ValueError):
                smoke_collectors.main()
        mkdir.assert_not_called()
        candidate.assert_not_called()

    def test_collector_directories_are_bounded_by_real_directory_boundaries(self):
        for path in ("/", "/etc", "/home", "/tmp", "/tmp-evil/run", "/tmp/../../etc",
                     collector_files.EVIDENCE_ROOT, str(collector_files.EVIDENCE_ROOT) + "-evil/run"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                collector_files.checked_directory(path)
        self.assertEqual(collector_files.checked_directory("/tmp/collector-proof"), Path("/tmp/collector-proof"))
        self.assertEqual(collector_files.checked_directory(collector_files.EVIDENCE_ROOT / "proof"),
                         collector_files.EVIDENCE_ROOT / "proof")

    def test_linked_collector_directory_cannot_redirect_host_io(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "alias").symlink_to("/etc", target_is_directory=True)
            with self.assertRaises(ValueError):
                collector_files.checked_directory(root / "alias/proof")

    def test_browser_cwd_is_explicit_and_does_not_change_the_parent(self):
        process = Mock()
        process.wait.return_value = 0
        context = Mock()
        context.__enter__ = Mock(return_value=process)
        context.__exit__ = Mock(return_value=False)
        before = Path.cwd()
        with patch.object(stack.subprocess, "Popen", return_value=context) as popen:
            stack.run_browser(["node", "fixture"], cwd=Path("/tmp/host-only"))
        self.assertEqual(popen.call_args.kwargs["cwd"], Path("/tmp/host-only"))
        self.assertEqual(Path.cwd(), before)

    def test_current_log_identity_accepts_unchanged_regular_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.log"
            path.write_text("original")
            with collector_files.open_runtime_file(path) as stream:
                collector_files.assert_current_runtime_file(path, stream)

    def test_current_log_identity_rejects_replacement_and_unsafe_leaves(self):
        for replacement in ("regular", "symlink", "hardlink", "fifo", "directory", "missing"):
            with self.subTest(replacement=replacement), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = root / "events.log"
                path.write_text("original")
                outside = root / "outside"
                outside.write_text("untouched")
                outside.chmod(0o640)
                with collector_files.open_runtime_file(path) as stream:
                    path.rename(root / "old.log")
                    if replacement == "regular":
                        path.write_text("original")  # Equal content/size is not identity.
                    elif replacement == "symlink":
                        path.symlink_to(outside)
                    elif replacement == "hardlink":
                        os.link(root / "old.log", path)
                    elif replacement == "fifo":
                        os.mkfifo(path)
                    elif replacement == "directory":
                        path.mkdir()
                    with self.assertRaises(AssertionError):
                        collector_files.assert_current_runtime_file(path, stream)
                self.assertEqual(outside.read_text(), "untouched")
                self.assertEqual(outside.stat().st_mode & 0o777, 0o640)

    def test_lifecycle_rejects_log_replacement_during_fault_and_recovery(self):
        for swap_request in (1, 2):
            with self.subTest(swap_request=swap_request), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "logs").mkdir()
                path = root / "logs/events.log"
                path.write_text("original")
                path.chmod(0o600)
                fixture = Mock(data=root)
                calls = []
                def request(_):
                    calls.append(1)
                    if len(calls) == swap_request:
                        path.rename(root / "logs/old.log")
                        path.write_text("candidate resumed on a new log")
                    return "trace", "request", {"status": 200}
                with self.assertRaisesRegex(AssertionError, "pathname was replaced"):
                    collector_lifecycle.verify(fixture, request, Mock(side_effect=[0, 1]))
                self.assertEqual((root / "logs/old.log").read_text(), "original")
                self.assertEqual((root / "logs/old.log").stat().st_mode & 0o777, 0o600)
                self.assertEqual(path.read_text(), "candidate resumed on a new log")
                fixture.stop.assert_not_called()

    def test_lifecycle_still_rejects_growth_of_the_original_log(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "logs").mkdir()
            path = root / "logs/events.log"
            path.write_text("original")
            calls = []
            def request(_):
                calls.append(1)
                if len(calls) == 2:
                    with path.open("a") as stream:
                        stream.write(" resumed")
                return "trace", "request", {"status": 200}
            with self.assertRaisesRegex(AssertionError, "failed sink silently resumed"):
                collector_lifecycle.verify(Mock(data=root), request, Mock(side_effect=[0, 1]))

    def test_control_creation_never_overwrites_existing_files_or_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "outside"
            target.write_text("untouched")
            target.chmod(0o640)
            control = root / "control"
            control.mkdir()
            (control / "browser.json").symlink_to(target)
            (control / "dangling.json").symlink_to(root / "must-not-exist")
            os.link(target, control / "hardlink.json")
            (control / "existing.json").write_text("keep")
            for name in ("browser.json", "dangling.json", "hardlink.json", "existing.json"):
                with self.subTest(name=name), self.assertRaises(FileExistsError):
                    stack.write(control, name, "replacement", private=True)
            self.assertEqual(target.read_text(), "untouched")
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)
            self.assertFalse((root / "must-not-exist").exists())
            self.assertEqual((control / "existing.json").read_text(), "keep")

    def test_control_names_and_linked_root_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("", ".", "..", "../outside", "/tmp/outside", "a/b", "a\\b", "a\n", "x" * 129):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    stack.write(root, name, "data")
            (root / "alias").symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError):
                stack.write(root / "alias", "outside", "data")
            self.assertFalse((root / "outside").exists())

    def test_control_permissions_use_created_handle_despite_leaf_swap(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "outside"
            target.write_text("untouched")
            target.chmod(0o640)
            original = os.fchmod
            def swap(fd, mode):
                (root / "browser.json").unlink()
                (root / "browser.json").symlink_to(target)
                original(fd, mode)
            with patch.object(collector_files.os, "fchmod", side_effect=swap):
                stack.write(root, "browser.json", "credential", private=True)
            self.assertEqual(target.read_text(), "untouched")
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)

    def test_runtime_links_and_special_files_are_rejected_without_side_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "outside"
            target.write_text("untouched")
            target.chmod(0o640)
            (root / "link").symlink_to(target)
            os.link(target, root / "hardlink")
            os.mkfifo(root / "pipe")
            (root / "dir").mkdir()
            for name in ("link", "hardlink", "pipe", "dir"):
                for mode in ("rb", "a"):
                    with self.subTest(name=name, mode=mode), self.assertRaises((OSError, ValueError)):
                        with collector_files.open_runtime_file(root / name, mode):
                            self.fail("unsafe evidence was opened")
            self.assertEqual(target.read_text(), "untouched")
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)

    def test_runtime_handle_survives_leaf_swap_without_following_new_link(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "outside"
            target.write_text("untouched")
            target.chmod(0o640)
            log = root / "events.log"
            log.write_text("original")
            with collector_files.open_runtime_file(log, "a") as stream:
                log.rename(root / "pinned.log")
                log.symlink_to(target)
                os.fchmod(stream.fileno(), 0o600)
                stream.write(" appended")
            self.assertEqual((root / "pinned.log").read_text(), "original appended")
            self.assertEqual(target.read_text(), "untouched")
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)
            with self.assertRaises(OSError):
                collector_logs.read_private(log)

    def test_control_mounts_are_individual_readonly_files_not_shared_parents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "control"
            root.mkdir()
            fixture = stack.Stack("podman", root)
            stack.write(root, "collector.json", {})
            self.assertEqual(fixture.mount("collector.json"), ["-v", f"{root}/collector.json:/etc/collector.json:ro,z"])
            for name in ("", ".", "..", "../private/browser.json"):
                with self.assertRaises(ValueError):
                    fixture.mount(name)
            with self.assertRaises(TypeError):
                fixture.mount("collector.json", writable=True)
            (root / "linked.json").symlink_to(root / "collector.json")
            with self.assertRaises(ValueError):
                fixture.mount("linked.json")
            fixture.data.mkdir()
            (fixture.data / "logs").mkdir()
            self.assertEqual(fixture.runtime_mount("logs", writable=True),
                             ["-v", f"{fixture.data}/logs:/fixture/logs:rw,z"])
            (fixture.data / "cache").symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError):
                fixture.runtime_mount("cache", writable=True)
            for name in ("", "control", "../control", "private"):
                with self.assertRaises(ValueError):
                    fixture.runtime_mount(name, writable=True)

    def test_host_only_credentials_ignore_container_planted_browser_link(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, private = root / "runtime", root / "private"
            runtime.mkdir()
            private.mkdir()
            target = root / "outside"
            target.write_text("untouched")
            (runtime / "browser.json").symlink_to(target)
            credential = stack.write(private, "browser.json", {"password": "test-only"}, private=True)
            self.assertEqual(credential.stat().st_mode & 0o777, 0o600)
            self.assertEqual(target.read_text(), "untouched")
            credential.unlink()
            self.assertFalse(credential.exists())

    def test_all_controls_exist_before_first_container_starts(self):
        def first_backend(fixture, *args, **kwargs):
            for name in ("prometheus.json", "jaeger.json", "grafana.env", "clickhouse.xml",
                         "signoz-collector.json", "collector.json", "php.conf", "fluxheim.toml", "secondary.toml"):
                self.assertTrue((fixture.root / name).is_file(), name)
            self.assertFalse((fixture.root / "browser.json").exists())
            raise RuntimeError("stop before containers")
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(os.sys, "argv", ["smoke", "--image", "test", "--output", directory + "/result"]), \
                patch.object(stack.Stack, "candidate", return_value="sha256:" + "a" * 64), \
                patch.object(stack.Stack, "backend", first_backend), patch.object(stack.Stack, "close"):
            with self.assertRaisesRegex(RuntimeError, "stop before containers"):
                smoke_collectors.main()

    def test_browser_failure_removes_host_only_credentials_before_container_cleanup(self):
        captured = []
        def candidate(fixture, reference):
            fixture.ports = {port: 12345 for port in smoke_collectors.PORTS}
            return "sha256:" + "a" * 64
        def browser(arguments, cwd):
            self.assertEqual(len(arguments), 2)
            path = cwd / "browser.json"
            self.assertEqual(path.parent.name, "private")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertIn("password", json.loads(path.read_text()))
            captured.append(path)
            raise RuntimeError("browser failed")
        def cleanup(fixture):
            self.assertEqual(len(captured), 1)
            self.assertFalse(captured[0].exists())
            self.assertTrue(captured[0].parent.exists())  # Not TemporaryDirectory cleanup.
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(os.sys, "argv", ["smoke", "--image", "test", "--output", directory + "/result"]), \
                patch.object(stack.Stack, "candidate", candidate), patch.object(stack.Stack, "backend"), \
                patch.object(stack.Stack, "start"), patch.object(stack.Stack, "close", cleanup), \
                patch.object(collector_signoz, "start"), patch.object(collector_signoz, "verify", return_value="dashboard"), \
                patch.object(smoke_collectors, "verify", return_value=[("a" * 32, "request")]), \
                patch.object(smoke_collectors, "run_browser", browser):
            with self.assertRaisesRegex(RuntimeError, "browser failed"):
                smoke_collectors.main()

    def test_images_are_digest_pinned(self):
        fixture = stack.Stack("podman", Path("/tmp/fixture"))
        self.assertEqual(len(fixture.images), 9)
        self.assertTrue(all("@sha256:" in value["image"] for value in fixture.images.values()))

    def test_mutable_backend_tag_is_rejected_before_execution(self):
        with patch.object(Path, "read_text", return_value='{"backend":{"image":"example:latest"}}'):
            with self.assertRaises(ValueError):
                stack.Stack("podman", Path("/tmp/fixture"))

    def test_runtime_is_closed_enum(self):
        with self.assertRaises(ValueError):
            stack.Stack("sh", Path("/tmp/fixture"))

    def test_candidate_cannot_be_an_option_and_is_resolved_once(self):
        fixture = stack.Stack("podman", Path("/tmp/fixture"))
        with patch.object(fixture, "command", return_value=json.dumps([{"Id": "sha256:" + "a" * 64}])) as command:
            self.assertEqual(fixture.candidate("localhost/fluxheim:test"), "sha256:" + "a" * 64)
            for reference in ("--help", "bad value", "image;command", "a\nimage"):
                with self.assertRaises(ValueError):
                    fixture.candidate(reference)
            command.assert_called_once_with("image", "inspect", "localhost/fluxheim:test")

    def test_mutable_candidate_identity_is_rejected(self):
        fixture = stack.Stack("podman", Path("/tmp/fixture"))
        with patch.object(fixture, "command", return_value='[{"Id":"image:tag"}]'):
            with self.assertRaises(ValueError):
                fixture.candidate("image:tag")

    def test_duplicate_role_cannot_overwrite_cleanup_ownership(self):
        fixture = stack.Stack("podman", Path("/tmp/fixture"))
        fixture.names["php"] = "owned-php"
        with self.assertRaises(ValueError):
            fixture.start("php", "test")
        self.assertEqual(fixture.names["php"], "owned-php")

    def test_container_calls_do_not_use_shell(self):
        fixture = stack.Stack("docker", Path("/tmp/fixture"))
        with patch.object(stack.subprocess, "run", return_value=Mock(stdout="ok", stderr="")) as run:
            self.assertEqual(fixture.command("inspect", "opaque;value"), "ok")
            self.assertEqual(run.call_args.args[0], ["docker", "inspect", "opaque;value"])
            self.assertNotIn("shell", run.call_args.kwargs)
            self.assertTrue(run.call_args.kwargs["check"])
            self.assertEqual(run.call_args.kwargs["timeout"], 120)

    def test_published_ports_are_loopback_only_and_ephemeral(self):
        fixture = stack.Stack("podman", Path("/tmp/fixture"))
        inspect = json.dumps([{"NetworkSettings": {"Ports": {"8088/tcp": [{"HostPort": "12345"}]}}}])
        with patch.object(fixture, "command", side_effect=["id", inspect]) as command:
            fixture.start("php", "test", ports=[8088], owner=True)
        args = command.call_args_list[0].args
        self.assertIn("127.0.0.1::8088", args)
        self.assertNotIn("--privileged", args)
        self.assertIn("--userns=keep-id", args)
        self.assertEqual(fixture.ports, {8088: 12345})

    def test_shared_network_and_user_namespace_for_podman(self):
        fixture = stack.Stack("podman", Path("/tmp/fixture"))
        fixture.names["php"] = "owned-php"
        with patch.object(fixture, "command") as command:
            fixture.start("origin", "test", owner=True)
        args = command.call_args.args
        self.assertIn("--userns", args)
        self.assertEqual(args.count("container:owned-php"), 2)

    def test_docker_does_not_use_podman_user_namespace_flags(self):
        fixture = stack.Stack("docker", Path("/tmp/fixture"))
        fixture.names["php"] = "owned-php"
        with patch.object(fixture, "command") as command:
            fixture.start("origin", "test", owner=True)
        self.assertNotIn("--userns", command.call_args.args)

    def test_partial_start_is_owned_for_cleanup(self):
        fixture = stack.Stack("podman", Path("/tmp/fixture"))
        with patch.object(fixture, "command", side_effect=OSError("failed")):
            with self.assertRaises(OSError):
                fixture.start("php", "test")
        self.assertEqual(list(fixture.names), ["php"])

    def test_cleanup_only_owned_names_in_reverse_order(self):
        fixture = stack.Stack("podman", Path("/tmp/fixture"))
        fixture.names = {"php": "own-php", "origin": "own-origin"}
        with patch.object(fixture, "command") as command:
            fixture.close()
        self.assertEqual([c.args for c in command.call_args_list],
                         [("rm", "-f", "-v", "own-origin"), ("rm", "-f", "-v", "own-php")])

    def test_cleanup_failure_is_not_silently_ignored(self):
        fixture = stack.Stack("podman", Path("/tmp/fixture"))
        fixture.names = {"php": "own-php"}
        with patch.object(fixture, "command", side_effect=OSError("failed")):
            with self.assertRaisesRegex(RuntimeError, "own-php"):
                fixture.close()

    def test_missing_collector_never_skips(self):
        with self.assertRaisesRegex(RuntimeError, "timed out"):
            stack.poll(lambda: False, "required backend", seconds=0)

    def test_bad_assertion_is_not_retried(self):
        def broken():
            raise AssertionError("bad signal")
        with self.assertRaisesRegex(AssertionError, "bad signal"):
            stack.poll(broken, "signal")

    def test_api_rejects_redirect_and_does_not_disclose_body(self):
        for status in (302, 401, 500):
            with self.subTest(status=status), patch.object(stack, "http", return_value=(status, b"secret")):
                with self.assertRaises(RuntimeError) as error:
                    stack.api(1, "/private?token=secret")
                self.assertNotIn("secret", str(error.exception))

    def test_response_is_bounded_and_connection_closed(self):
        connection = Mock()
        connection.getresponse.return_value.read.return_value = b"x" * (stack.LIMIT + 1)
        with patch.object(stack.http_client, "HTTPConnection", return_value=connection):
            with self.assertRaisesRegex(RuntimeError, "exceeded"):
                stack.http(12345)
        connection.close.assert_called_once()
        connection.getresponse.return_value.read.assert_called_once_with(stack.LIMIT + 1)

    def test_collected_log_canary_and_size_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "logs"
            for data in (collector_logs.CANARY, "x" * (stack.LIMIT + 1)):
                path.write_text(data)
                with self.assertRaises(AssertionError):
                    collector_logs.read_private(path)

    def test_partial_export_record_waits_but_malformed_complete_record_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "logs"
            path.write_text('{"partial":')
            self.assertEqual(collector_logs.records(path), [])
            path.write_text('invalid\n')
            with self.assertRaises(json.JSONDecodeError):
                collector_logs.records(path)

    def test_configs_preserve_security_and_distinct_ingest_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            collector_configs.fixtures(root)
            collector_configs.collector(root, signoz=True)
            config = json.loads((root / "collector.json").read_text())
            self.assertEqual(config["receivers"]["otlp"]["protocols"]["http"]["endpoint"], "127.0.0.1:4318")
            self.assertEqual(config["exporters"]["otlphttp/signoz"]["endpoint"], "http://127.0.0.1:4321")
            self.assertIn("memory_limiter", config["processors"])
            text = (root / "fluxheim.toml").read_text()
            self.assertNotIn("verify_cert = false", text)
            self.assertIn('mode = "external"', text)
            self.assertEqual((root / "key.pem").stat().st_mode & 0o777, 0o600)

    def test_dashboard_drift_and_missing_data_semantics(self):
        for name, content in dashboards.dashboards():
            self.assertEqual(json.loads((stack.ASSETS / name).read_text()), content)
            encoded = json.dumps(content)
            self.assertNotIn("vector(0)", encoded)
            self.assertNotIn("password", encoded.lower())
            self.assertIn("vhost", encoded)

    def test_geoip_maps_use_local_country_shapes_and_only_real_denials(self):
        grafana = dashboards.grafana("geoip")
        maps = [p for p in grafana["panels"] if p["type"] == "geomap"]
        self.assertEqual(len(maps), 2)
        for panel, metric in zip(maps, ("requests", "policy_decisions")):
            options = panel["options"]
            self.assertEqual(options["basemap"]["config"]["src"], "public/maps/countries.geojson")
            self.assertNotIn("://", json.dumps(options))
            layer, = options["layers"]
            self.assertEqual(layer["location"]["lookup"], "country")
            target, = panel["targets"]
            self.assertTrue(target["instant"])
            for term in (f"fluxheim_geoip_{metric}_total", 'country=~"[A-Z]{2}"', 'vhost=~"$vhost"',
                         'job="$job"', 'instance=~"$instance"', "increase(", "[$__range]"):
                self.assertIn(term, target["expr"])
            self.assertEqual('outcome="deny"' in target["expr"], metric == "policy_decisions")

    def test_signoz_keeps_promql_and_native_maps_compatible(self):
        charts = dashboards.signoz("geoip")["spec"]["panels"]
        self.assertNotIn("GeoMapPanel", json.dumps(charts))
        maps = dashboards.signoz("geomap")["spec"]["panels"]
        for i, metric in enumerate(("requests", "policy_decisions"), 1):
            panel = maps[f"panel-{i}"]["spec"]
            self.assertEqual(panel["plugin"]["kind"], "signoz/GeoMapPanel")
            query, = panel["queries"]
            self.assertEqual(query["kind"], "scalar")
            plugin = query["spec"]["plugin"]
            self.assertEqual(plugin["kind"], "signoz/BuilderQuery")
            spec = plugin["spec"]
            self.assertEqual(spec["groupBy"][0]["name"], "country")
            self.assertEqual(spec["aggregations"][0]["metricName"], f"fluxheim_geoip_{metric}_total")
            self.assertEqual(spec["aggregations"][0]["timeAggregation"], "increase")
            expression = spec["filter"]["expression"]
            for term in ("$vhost", "$service", "^[A-Z]{2}$"):
                self.assertIn(term, expression)
            self.assertEqual("outcome = 'deny'" in expression, metric == "policy_decisions")

    def test_optional_modules_use_correct_scope_and_histogram_names(self):
        panels = dashboards.grafana("modules")["panels"]
        for panel in panels:
            query = panel["targets"][0]["expr"]
            scoped = any(f"fluxheim_{name}_" in query for name in (
                "cache", "php", "load_balancer", "edge_policy", "grpc", "websocket", "response_compressions"))
            self.assertEqual('vhost=~"$vhost"' in query, scoped, panel["title"])
        signoz = json.dumps(dashboards.signoz("modules"))
        for name in ("grpc_call", "websocket_tunnel", "cache_operation"):
            self.assertIn(f"fluxheim_{name}_duration_seconds.", signoz)
        self.assertIn("fluxheim_geoip_lookup_duration_seconds.bucket", json.dumps(dashboards.signoz("geoip")))

    def test_signoz_uses_otlp_histogram_component_names(self):
        query = 'histogram_quantile(0.95,sum by(le)(rate(fluxheim_http_request_duration_seconds_bucket{%s}[1m])))'
        converted = dashboards.signoz_query(query)
        self.assertIn('{"fluxheim_http_request_duration_seconds.bucket",%s}', converted)
        self.assertNotIn("seconds_bucket", converted)
        self.assertEqual(dashboards.signoz_query('fluxheim_http_requests_total{%s}'), 'fluxheim_http_requests_total{%s}')
        self.assertEqual(dashboards.signoz_query('fluxheim_php_request_duration_seconds_count{%s}'),
                         '{"fluxheim_php_request_duration_seconds.count",%s}')

    def test_empty_or_nonfinite_chart_is_not_proof(self):
        for result in (None, [], [{"aggregations": None}], [{"aggregations": [{"series": None}]}],
                       [{"aggregations": [{"series": [{"values": [{"value": "NaN"}]}]}]}]):
            self.assertFalse(collector_signoz.has_chart_points({"data": {"data": {"results": result}}}))
        with self.assertRaises(KeyError):
            collector_signoz.has_chart_points({"data": {"error": "bad response"}})
        self.assertTrue(collector_signoz.has_chart_points({"data": {"data": {"results": [
            {"aggregations": [{"series": [{"values": [{"value": 0}]}]}]}]}}}))

    def test_visible_chart_requires_two_finite_samples_in_one_series(self):
        response = {"data": {"data": {"results": [{"aggregations": [{"series": [
            {"values": [{"value": 0}, {"value": "NaN"}]}, {"values": [{"value": 1}]}]}]}]}}}
        self.assertFalse(collector_signoz.has_chart_points(response, minimum=2))
        response["data"]["data"]["results"][0]["aggregations"][0]["series"][0]["values"].append({"value": 0})
        self.assertTrue(collector_signoz.has_chart_points(response, minimum=2))

    def test_build_contexts_exclude_private_vm_state_and_node_modules(self):
        docker = (stack.ROOT / ".dockerignore").read_text()
        self.assertEqual(docker, (stack.ROOT / ".containerignore").read_text())
        for path in ("release-reports", "**/node_modules", ".git", "target"):
            self.assertIn(path, docker.splitlines())

    def test_required_mode_dispatches_before_optional_smoke_setup(self):
        script = (stack.ROOT / "scripts/smoke_observability_local.sh").read_text()
        self.assertLess(script.index("--required-collectors"), script.index("mktemp"))
        wrapper = (stack.ROOT / "scripts/check_collectors.sh").read_text()
        self.assertIn("--required-collectors", wrapper)
        self.assertNotIn("--stack grafana", wrapper)

    def test_doc_links_skip_installed_packages_but_check_project_docs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            vendor = root / "tools/browser/node_modules/package"
            vendor.mkdir(parents=True)
            (vendor / "README.md").write_text("[upstream-only](not-shipped.md)\n")
            command = ["perl", str(stack.ROOT / "scripts/check-doc-links.pl")]
            result = subprocess.run(command, cwd=root, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0)
            (root / "README.md").write_text("[broken project link](missing.md)\n")
            result = subprocess.run(command, cwd=root, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"broken local link: missing.md", result.stderr)

    def test_optimized_python_cannot_disable_live_assertions(self):
        result = subprocess.run([os.sys.executable, "-O", str(stack.ROOT / "scripts/smoke_collectors.py"), "--help"],
                                text=True, capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)

    def test_browser_timeout_reaps_its_process_group(self):
        process = Mock(pid=12345)
        process.wait.side_effect = [subprocess.TimeoutExpired("node", 1), 0]
        context = Mock()
        context.__enter__ = Mock(return_value=process)
        context.__exit__ = Mock(return_value=False)
        with patch.object(stack.subprocess, "Popen", return_value=context) as popen, patch.object(stack.os, "killpg") as kill:
            with self.assertRaisesRegex(RuntimeError, "deadline"):
                stack.run_browser(["node", "fixture"], timeout=1)
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        kill.assert_called_once_with(12345, stack.signal.SIGTERM)
        self.assertEqual(process.wait.call_count, 2)


if __name__ == "__main__":
    unittest.main()
