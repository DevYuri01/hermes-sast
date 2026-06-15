import unittest
from pathlib import Path

from hermes_engine import render_html_report, scan_diff, scan_directory, scan_file


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = PROJECT_ROOT / "samples"


class HermesRegressionTests(unittest.TestCase):

    def test_scan_directory_metadata(self):
        result = scan_directory(SAMPLES)
        metadata = result["metadata"]

        self.assertGreaterEqual(metadata["total_files_scanned"], 6)
        self.assertIn("risk_score", metadata)
        self.assertIn("highest_severity", metadata)
        self.assertIn("top_categories", metadata)
        self.assertIn("top_vulnerability_types", metadata)
        self.assertGreater(metadata["risk_score"], 0)

    def test_samples_cover_main_categories(self):
        result = scan_directory(SAMPLES)
        categories = {finding.category for finding in result["findings"]}

        expected_categories = {
            "Python Security",
            "Web Security",
            "API Security",
            "LLM Security",
            "Secrets",
        }
        self.assertTrue(expected_categories.issubset(categories))

    def test_sample_minimum_findings(self):
        expected_minimums = {
            "vulnerable_api.py": 8,
            "vulnerable_app.py": 8,
            "vulnerable_frontend_ai.html": 5,
            "vulnerable_llm_app.py": 4,
            "vulnerable_page.html": 8,
            "vulnerable_script.js": 6,
        }

        for filename, minimum in expected_minimums.items():
            with self.subTest(filename=filename):
                result = scan_file(SAMPLES / filename)
                self.assertGreaterEqual(len(result["findings"]), minimum)

    def test_findings_include_rule_id_field(self):
        result = scan_file(SAMPLES / "vulnerable_api.py")
        finding_dict = result["findings"][0].to_dict()

        self.assertIn("rule_id", finding_dict)

    def test_findings_include_estimated_cvss_fields(self):
        result = scan_file(SAMPLES / "data_flow_vulnerable.py", scan_mode="deep")
        command_finding = next(finding for finding in result["findings"] if finding.vuln_type == "Command Injection")
        finding_dict = command_finding.to_dict()

        self.assertEqual(finding_dict["cvss_score"], 9.8)
        self.assertEqual(finding_dict["cvss_severity"], "Critical")
        self.assertIn("CVSS", finding_dict["cvss_vector"])
        self.assertEqual(finding_dict["cvss_version"], "CVSS v4.0 estimado")

    def test_data_flow_contains_source_propagation_and_sink(self):
        result = scan_file(SAMPLES / "data_flow_vulnerable.py", scan_mode="deep")
        command_findings = [finding for finding in result["findings"] if finding.vuln_type == "Command Injection"]

        self.assertTrue(command_findings)
        flow = command_findings[0].data_flow
        stages = {step["stage"] for step in flow}
        self.assertIn("Entrada", stages)
        self.assertIn("Propagacao", stages)
        self.assertIn("Sink", stages)
        self.assertEqual(command_findings[0].sink, "os.system")

    def test_threat_model_detects_backend_frontend_and_llm_surfaces(self):
        result = scan_directory(SAMPLES, scan_mode="deep")
        surface_names = {surface["name"] for surface in result["metadata"]["threat_model"]["surfaces"]}

        self.assertIn("Flask routes/API", surface_names)
        self.assertIn("Browser DOM", surface_names)
        self.assertIn("LLM input/output", surface_names)

    def test_deep_scan_fills_validation_fields(self):
        result = scan_file(SAMPLES / "data_flow_vulnerable.py", scan_mode="deep")
        finding = result["findings"][0]

        self.assertTrue(finding.validation_status)
        self.assertTrue(finding.confidence_reason)

    def test_diff_scan_marks_introduced_findings(self):
        result = scan_diff(SAMPLES / "sample.diff")

        self.assertTrue(result["findings"])
        self.assertTrue(all(finding.introduced_in_diff for finding in result["findings"]))
        self.assertGreater(result["metadata"]["introduced_findings_count"], 0)

    def test_critical_findings_include_fix_suggestion(self):
        result = scan_file(SAMPLES / "data_flow_vulnerable.py", scan_mode="deep")
        critical_findings = [finding for finding in result["findings"] if finding.severity == "CRITICAL"]

        self.assertTrue(critical_findings)
        self.assertTrue(critical_findings[0].fix_suggestion)

    def test_secrets_are_masked_in_diff_evidence(self):
        result = scan_diff(SAMPLES / "sample.diff")
        secret_findings = [finding for finding in result["findings"] if finding.vuln_type == "Hardcoded Secret"]

        self.assertTrue(secret_findings)
        self.assertIn("***MASKED***", secret_findings[0].evidence)
        self.assertNotIn("demo-secret-key", secret_findings[0].evidence)

    def test_html_report_is_self_contained_and_interactive(self):
        result = scan_file(SAMPLES / "vulnerable_script.js")
        html = render_html_report(result["findings"], result["metadata"])

        self.assertIn("<style>", html)
        self.assertIn('<script id="report-data" type="application/json">', html)
        self.assertIn('<script>', html)
        self.assertIn('id="findings-body"', html)
        self.assertIn('id="search"', html)
        self.assertIn("detail-toggle", html)


if __name__ == "__main__":
    unittest.main()
