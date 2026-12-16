#!/usr/bin/env python3
"""Keep the tracing option inventory and executable example honest."""
import re
import tomllib
import unittest

from smoke_tracing_examples import EXAMPLE, UNUSED_ATTRIBUTES, ROOT, check_native_attributes, prepare_endpoints, spans


class TracingGuideTests(unittest.TestCase):
    def test_complete_recipe_has_deliberate_loopback_trust(self):
        value = tomllib.loads(EXAMPLE.read_text())
        self.assertEqual(value["server"]["trusted_proxies"], ["127.0.0.1"])
        self.assertEqual(value["server"]["listen"], ["127.0.0.1:8080"])
        self.assertEqual(value["tracing"]["otlp"]["endpoint"], "http://127.0.0.1:4318/v1/traces")
        self.assertTrue(value["metrics"]["require_loopback"])
        self.assertNotIn("admin", value)

    def test_dynamic_ports_do_not_match_the_collector_port_prefix(self):
        source = prepare_endpoints(EXAMPLE.read_text(), public=43181, metrics=43182,
                                   origin=43183, collector=43184)
        config = tomllib.loads(source)
        self.assertEqual(config["server"]["listen"], ["127.0.0.1:43181"])
        self.assertEqual(config["metrics"]["listen"], "127.0.0.1:43182")
        self.assertEqual(config["vhosts"][0]["routes"][0]["proxy"]["upstreams"], ["127.0.0.1:43183"])
        self.assertEqual(config["tracing"]["otlp"]["endpoint"], "http://127.0.0.1:43184/v1/traces")

    def test_missing_or_duplicate_collector_setting_still_fails(self):
        source = EXAMPLE.read_text()
        endpoint = 'endpoint = "http://127.0.0.1:4318/v1/traces"'
        for invalid in (source.replace(endpoint, ""), source + "\n" + endpoint):
            with self.assertRaisesRegex(ValueError, "example marker must occur once"):
                prepare_endpoints(invalid, public=43181, metrics=43182, origin=43183, collector=43184)

    def test_all_eleven_options_have_a_reference_row(self):
        source = (ROOT / "crates/fluxheim-config/src/config_observability.rs").read_text()
        guide = (ROOT / "docs/guides/opentelemetry-tracing.md").read_text()
        count = 0
        for struct, prefix in [("TracingConfig", "tracing"), ("OtlpTraceExportConfig", "tracing.otlp")]:
            body = source.split(f"pub struct {struct} {{", 1)[1].split("\n}", 1)[0]
            for field in re.findall(r"pub (\w+):", body):
                if field != "otlp":
                    self.assertIn(f"| `{prefix}.{field}` |", guide)
                    count += 1
        self.assertEqual(count, 11)

    def test_only_selected_resource_and_upstream_are_present(self):
        span = {"name": "HTTP request", "attributes": [
            {"key": key, "value": {"stringValue": value}} for key, value in (
                ("fluxheim.vhost", "tracing-guide"), ("fluxheim.route", "application"),
                ("fluxheim.load_balancer.upstream", "origin-a"))]}
        check_native_attributes(span)
        for field in span["attributes"]:
            with self.assertRaises(AssertionError):
                check_native_attributes({**span, "attributes": [a for a in span["attributes"] if a != field]})
        for name in UNUSED_ATTRIBUTES:
            with self.assertRaises(AssertionError):
                check_native_attributes({**span, "attributes": span["attributes"] + [{"key": name, "value": {}}]})
        self.assertEqual(spans([{"resourceSpans": [{"scopeSpans": [{"spans": [span]}]}]}]), [span])



if __name__ == "__main__":
    unittest.main()
