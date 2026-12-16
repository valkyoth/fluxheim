#!/usr/bin/env python3
"""Check documented panels, signal paths and fixture coverage."""
import json
import unittest
from unittest.mock import patch

import collector_configs
from collector_stack import ROOT
from generate_observability_dashboards import DIRECT_ONLY, ON_ACTIVITY, PANELS, grafana, signoz
from smoke_collectors import finite
from smoke_collector_guide import HEALTH, exported_names


class CollectorGuideTests(unittest.TestCase):
    def test_all_seventeen_panels_are_explained(self):
        guide = (ROOT / "docs/guides/collector-integrations.md").read_text()
        self.assertEqual(len(PANELS), 17)
        for title, _, _ in PANELS:
            self.assertIn(f"| {title} |", guide)

    def test_only_direct_scrape_can_populate_exporter_health(self):
        graf = grafana()
        variables = {var["name"]: var for var in graf["templating"]["list"]}
        for job in ("job", "direct_job"):
            self.assertFalse(variables[job]["multi"])
            self.assertFalse(variables[job].get("includeAll"))
        self.assertIn(HEALTH, variables["direct_job"]["query"])
        self.assertIn('job="$direct_job"', variables["direct_instance"]["query"])
        for panel in graf["panels"]:
            expr = panel["targets"][0]["expr"]
            if panel["id"] == DIRECT_ONLY:
                self.assertIn(HEALTH, expr)
                self.assertIn('job="$direct_job",instance=~"$direct_instance"', expr)
                self.assertIn("by (instance, signal)", expr)
                self.assertNotIn("$job", expr)
            else:
                self.assertIn('job="$job",instance=~"$instance"', expr)
                self.assertNotIn(HEALTH, expr)
            if panel["id"] in ON_ACTIVITY:
                self.assertIn("Unavailable", panel["description"])
        otlp = signoz()["spec"]
        self.assertNotIn(HEALTH, json.dumps(otlp))
        self.assertNotIn("or vector(0)", json.dumps([graf, otlp]))
        expected = {f"panel-{p['id']}" for p in graf["panels"] if p["id"] != DIRECT_ONLY}
        self.assertEqual(set(otlp["panels"]), expected)
        grid = otlp["layouts"][0]["spec"]["items"]
        self.assertEqual([x["content"]["$ref"].split("/")[-1] for x in grid], list(otlp["panels"]))
        self.assertEqual(len({(item["x"], item["y"]) for item in grid}), len(expected))

    def test_empty_or_invalid_results_do_not_count_as_measurements(self):
        self.assertTrue(finite([{"value": [1, "0"]}]))
        self.assertFalse(finite([]))
        for bad in ("NaN", "+Inf", "-Inf"):
            self.assertFalse(finite([{"value": [1, "1"]}, {"value": [1, bad]}]))

    def test_fixture_jobs_do_not_substitute_for_each_other(self):
        # Test generated data independently of the Linux-only container mount writer.
        with patch.object(collector_configs, "write") as writer:
            collector_configs.collector(None, signoz=True)
            collector_configs.grafana_configs(None, "fixture-not-a-real-credential", secondary=True)
        configs = {call.args[1]: call.args[2] for call in writer.call_args_list}
        collector, prometheus = configs["collector.json"], configs["prometheus.json"]
        self.assertEqual(collector["service"]["pipelines"]["metrics"]["receivers"], ["otlp"])
        self.assertEqual({job["job_name"] for job in prometheus["scrape_configs"]},
                         {"fluxheim-scrape", "fluxheim-otlp"})
        self.assertEqual(prometheus["scrape_configs"][0]["static_configs"][0]["targets"],
                         ["127.0.0.1:9091", "127.0.0.1:9092"])
        self.assertNotIn("rule_files", prometheus)

    def test_wire_name_reader_checks_actual_metrics_not_resource_attributes(self):
        payload = {"resourceMetrics": [{"resource": {"attributes": [{"key": HEALTH}]},
                    "scopeMetrics": [{"metrics": [{"name": "fluxheim_http_requests_total"}]}]}]}
        self.assertEqual(exported_names(payload), {"fluxheim_http_requests_total"})
        with self.assertRaises(KeyError):
            exported_names({"resourceSpans": []})



if __name__ == "__main__":
    unittest.main()
