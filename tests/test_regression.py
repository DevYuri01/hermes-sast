import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
import json
from unittest.mock import patch

import hermes_engine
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
        self.assertIn("owasp_coverage", metadata)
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
            "vulnerable_frontend_ai.html": 4,
            "vulnerable_llm_app.py": 4,
            "vulnerable_page.html": 6,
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
        self.assertIn("Propagação", stages)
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
        self.assertIn("app.py", result["metadata"]["changed_files"])
        self.assertEqual(result["metadata"]["changed_files_count"], 1)
        self.assertIn("CRITICAL", result["metadata"]["introduced_findings_by_severity"])
        self.assertEqual(result["metadata"]["introduced_highest_severity"], "CRITICAL")

    def test_critical_findings_include_fix_suggestion(self):
        result = scan_file(SAMPLES / "data_flow_vulnerable.py", scan_mode="deep")
        critical_findings = [finding for finding in result["findings"] if finding.severity == "CRITICAL"]

        self.assertTrue(critical_findings)
        self.assertTrue(critical_findings[0].fix_suggestion)
        self.assertIn("allowlist", critical_findings[0].fix_suggestion)

    def test_priority_findings_include_actionable_context(self):
        result = scan_file(SAMPLES / "data_flow_vulnerable.py", scan_mode="deep")
        command_finding = next(finding for finding in result["findings"] if finding.vuln_type == "Command Injection")

        self.assertEqual(command_finding.source, "input")
        self.assertEqual(command_finding.sink, "os.system")
        self.assertEqual(command_finding.validation_status, "likely_true_positive")
        self.assertIn("origem", command_finding.confidence_reason)
        self.assertIn("sink", command_finding.confidence_reason)
        self.assertTrue(command_finding.data_flow)

    def test_dom_xss_context_points_to_browser_source_and_dom_sink(self):
        result = scan_file(SAMPLES / "vulnerable_page.html", scan_mode="deep")
        dom_finding = next(
            finding
            for finding in result["findings"]
            if finding.vuln_type == "DOM XSS" and "innerHTML" in finding.evidence
        )

        self.assertIn("browser", dom_finding.source)
        self.assertEqual(dom_finding.sink, "innerHTML")
        self.assertIn("textContent", dom_finding.fix_suggestion)
        self.assertEqual(dom_finding.validation_status, "likely_true_positive")

    def test_secrets_are_masked_in_regular_file_evidence(self):
        for filename in ["vulnerable_page.html", "vulnerable_script.js", "vulnerable_llm_app.py"]:
            with self.subTest(filename=filename):
                result = scan_file(SAMPLES / filename, scan_mode="deep")
                secret_finding = next(finding for finding in result["findings"] if finding.vuln_type == "Hardcoded Secret")

                self.assertIn("***MASKED***", secret_finding.evidence)
                self.assertNotIn("demo", secret_finding.evidence)
                self.assertEqual(secret_finding.source, "hardcoded literal")
                self.assertEqual(secret_finding.sink, "repository secret exposure")

    def test_prompt_injection_context_is_actionable(self):
        result = scan_file(SAMPLES / "vulnerable_llm_app.py", scan_mode="deep")
        prompt_finding = next(finding for finding in result["findings"] if finding.vuln_type == "Prompt Injection Risk")

        self.assertTrue(prompt_finding.source)
        self.assertTrue(prompt_finding.sink)
        self.assertIn("instruções internas", prompt_finding.fix_suggestion)
        self.assertIn(prompt_finding.validation_status, {"likely_true_positive", "needs_review"})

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
        self.assertIn("Cobertura OWASP", html)
        self.assertIn("Controles mapeados", html)

    def test_owasp_coverage_matrix_summarizes_rules_and_detected_controls(self):
        result = scan_directory(SAMPLES, scan_mode="deep")
        coverage = result["metadata"]["owasp_coverage"]

        self.assertGreaterEqual(coverage["summary"]["covered_controls"], 1)
        self.assertGreaterEqual(coverage["summary"]["covered_rules"], 1)
        self.assertGreaterEqual(coverage["summary"]["detected_controls"], 1)

        rows = coverage["rows"]
        owasp_keys = {row["owasp"] for row in rows}
        self.assertIn("OWASP A03 Injection", owasp_keys)
        self.assertTrue(all("rules" in row for row in rows))

    def test_precision_suppresses_clear_false_positive_patterns(self):
        with TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            python_file = temp_path / "safe.py"
            html_file = temp_path / "safe.html"
            env_example = temp_path / ".env.example"

            python_file.write_text(
                "\n".join(
                    [
                        "cursor.execute('select * from users where id = ?', (user_id,))",
                        "subprocess.run(['echo', user_input], shell=False)",
                    ]
                ),
                encoding="utf-8",
            )
            html_file.write_text(
                "<script>target.innerHTML = DOMPurify.sanitize(userInput)</script>",
                encoding="utf-8",
            )
            env_example.write_text("API_KEY=your_api_key\n", encoding="utf-8")

            result = scan_directory(temp_path, scan_mode="deep")

        self.assertEqual(result["findings"], [])
        self.assertEqual(result["metadata"]["project_score"], 100)

    def test_python_flow_records_transformations_and_ignores_static_sql(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "flow.py"
            target.write_text(
                "\n".join(
                    [
                        "from flask import request",
                        "import os",
                        "raw_command = request.args.get('cmd')",
                        "command = 'echo ' + raw_command.strip()",
                        "os.system(command)",
                        "query = f'SELECT * FROM users WHERE id = 42'",
                        "cursor.execute(query)",
                    ]
                ),
                encoding="utf-8",
            )
            result = scan_file(target, scan_mode="deep")

        command_finding = next(finding for finding in result["findings"] if finding.vuln_type == "Command Injection")
        stages = {step["stage"] for step in command_finding.data_flow}
        finding_types = {finding.vuln_type for finding in result["findings"]}

        self.assertEqual(command_finding.source, "request.args.get")
        self.assertEqual(command_finding.sink, "os.system")
        self.assertEqual(command_finding.confidence, "HIGH")
        self.assertEqual(command_finding.validation_status, "likely_true_positive")
        self.assertIn("Transformação", stages)
        self.assertNotIn("SQL Injection", finding_types)

    def test_js_flow_calibrates_confirmed_and_unconfirmed_dom_sinks(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            vulnerable = root / "vulnerable.js"
            safe = root / "safe.js"
            unknown = root / "unknown.js"
            vulnerable.write_text(
                "\n".join(
                    [
                        "const raw = window.location.hash;",
                        "const message = raw.substring(1);",
                        "document.body.innerHTML = message;",
                    ]
                ),
                encoding="utf-8",
            )
            safe.write_text(
                "\n".join(
                    [
                        "const raw = window.location.hash;",
                        "const message = DOMPurify.sanitize(raw);",
                        "document.body.innerHTML = message;",
                    ]
                ),
                encoding="utf-8",
            )
            unknown.write_text("document.body.innerHTML = renderStatus();\n", encoding="utf-8")

            vulnerable_result = scan_file(vulnerable, scan_mode="deep")
            safe_result = scan_file(safe, scan_mode="deep")
            unknown_result = scan_file(unknown, scan_mode="deep")

        dom_finding = next(finding for finding in vulnerable_result["findings"] if finding.vuln_type == "DOM XSS")
        unknown_finding = next(finding for finding in unknown_result["findings"] if finding.vuln_type == "DOM XSS")

        self.assertEqual(dom_finding.source, "browser location")
        self.assertEqual(dom_finding.sink, "innerHTML")
        self.assertEqual(dom_finding.confidence, "HIGH")
        self.assertEqual(dom_finding.validation_status, "likely_true_positive")
        self.assertIn("Transformação", {step["stage"] for step in dom_finding.data_flow})
        self.assertNotIn("DOM XSS", {finding.vuln_type for finding in safe_result["findings"]})
        self.assertEqual(unknown_finding.confidence, "LOW")
        self.assertEqual(unknown_finding.validation_status, "needs_review")

    def test_default_credentials_are_detected_without_exposing_values(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "settings.py"
            target.write_text(
                'LOGIN = "admin"\nPASSWORD = "admin"\n',
                encoding="utf-8",
            )
            result = scan_file(target, scan_mode="deep")

        finding = next(finding for finding in result["findings"] if finding.vuln_type == "Default Credentials")
        self.assertEqual(finding.severity, "HIGH")
        self.assertIn("mascarados", finding.evidence)
        self.assertNotIn("admin", finding.evidence.lower())

    def test_non_default_credentials_do_not_trigger_default_credentials_rule(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "settings.py"
            target.write_text(
                'LOGIN = "service_account"\nPASSWORD = "unique-value-2026"\n',
                encoding="utf-8",
            )
            result = scan_file(target, scan_mode="deep")

        self.assertNotIn("Default Credentials", {finding.vuln_type for finding in result["findings"]})

    def test_default_credentials_are_detected_in_env_file(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / ".env"
            target.write_text("LOGIN=admin\nPASSWORD=admin\n", encoding="utf-8")
            result = scan_file(target, scan_mode="deep")

        self.assertIn("Default Credentials", {finding.vuln_type for finding in result["findings"]})

    def test_incremental_cache_reuses_unchanged_file_findings(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target = root / "app.py"
            cache_path = root / "cache.json"
            target.write_text("import os\nos.system(input())\n", encoding="utf-8")

            first_result = scan_directory(root, cache_path=cache_path)
            cache_created = cache_path.exists()
            with patch("hermes_engine._scan_file_findings", wraps=hermes_engine._scan_file_findings) as scanner:
                second_result = scan_directory(root, cache_path=cache_path)

        self.assertTrue(cache_created)
        self.assertEqual(first_result["metadata"]["incremental_cache"]["misses"], 1)
        self.assertEqual(second_result["metadata"]["incremental_cache"]["hits"], 1)
        scanner.assert_not_called()
        self.assertEqual(
            [finding.to_dict() for finding in first_result["findings"]],
            [finding.to_dict() for finding in second_result["findings"]],
        )

    def test_incremental_cache_invalidates_changed_file(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target = root / "app.py"
            cache_path = root / "cache.json"
            target.write_text("value = 1\n", encoding="utf-8")
            scan_directory(root, cache_path=cache_path)
            target.write_text("import os\nos.system(input())\n", encoding="utf-8")

            with patch("hermes_engine._scan_file_findings", wraps=hermes_engine._scan_file_findings) as scanner:
                result = scan_directory(root, cache_path=cache_path)

        self.assertEqual(result["metadata"]["incremental_cache"]["hits"], 0)
        self.assertEqual(result["metadata"]["incremental_cache"]["misses"], 1)
        self.assertEqual(scanner.call_count, 1)

    def test_manifest_skips_files_larger_than_configured_limit(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target = root / "large.py"
            target.write_text("#" * 100, encoding="utf-8")
            result = scan_directory(root, use_cache=False, max_file_size=10)

        manifest = result["metadata"]["scan_manifest"]
        self.assertEqual(result["metadata"]["total_files_scanned"], 0)
        self.assertEqual(manifest["candidate_files"], 0)
        self.assertEqual(manifest["skipped_by_reason"]["file_too_large"], 1)

    def test_direct_file_scan_respects_maximum_file_size(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "large.py"
            target.write_text("import os\nos.system(input())\n" + ("#" * 200), encoding="utf-8")

            result = scan_file(target, max_file_size=20)

        self.assertEqual(result["metadata"]["total_files_scanned"], 0)
        self.assertEqual(result["metadata"]["scan_manifest"]["skipped_by_reason"]["file_too_large"], 1)

    def test_invalid_python_file_does_not_abort_directory_scan(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "valid.py").write_text("import os\nos.system(input())\n", encoding="utf-8")
            (root / "broken.py").write_text("def broken(:\n", encoding="utf-8")

            result = scan_directory(root, use_cache=False)

        self.assertIn("Command Injection", {finding.vuln_type for finding in result["findings"]})
        self.assertEqual(len(result["metadata"]["scan_errors"]), 1)
        self.assertEqual(result["metadata"]["scan_errors"][0]["path"], "broken.py")

    def test_comments_do_not_suppress_injection_findings(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            javascript = root / "commented.js"
            python_file = root / "commented.py"
            javascript.write_text(
                "document.body.innerHTML = window.location.hash; // sanitize(unrelated)\n",
                encoding="utf-8",
            )
            python_file.write_text(
                "from flask import request\nimport os\nos.system(request.args.get('cmd')) # shell=False\n",
                encoding="utf-8",
            )

            javascript_result = scan_file(javascript, scan_mode="deep")
            python_result = scan_file(python_file, scan_mode="deep")

        self.assertIn("DOM XSS", {finding.vuln_type for finding in javascript_result["findings"]})
        self.assertIn("Command Injection", {finding.vuln_type for finding in python_result["findings"]})

    def test_static_inline_event_does_not_trigger_dom_xss(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "safe_event.html"
            target.write_text(
                '<button onclick="alert(\'ok\')">Teste</button>\n',
                encoding="utf-8",
            )
            result = scan_file(target, scan_mode="deep")

        self.assertNotIn("DOM XSS", {finding.vuln_type for finding in result["findings"]})

    def test_static_document_write_literal_is_suppressed(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "safe_literal.html"
            target.write_text(
                "<script>document.write('status ok')</script>\n",
                encoding="utf-8",
            )
            result = scan_file(target, scan_mode="deep")

        self.assertNotIn("DOM XSS", {finding.vuln_type for finding in result["findings"]})

    def test_mixed_content_duplicates_are_collapsed(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "mixed.html"
            target.write_text(
                '<img src="http://example.com/banner.png" alt="Imagem">\n',
                encoding="utf-8",
            )
            result = scan_file(target, scan_mode="deep")

        mixed_findings = [finding for finding in result["findings"] if finding.vuln_type == "Mixed Content"]
        self.assertEqual(len(mixed_findings), 1)

    def test_anchor_http_link_is_not_treated_as_mixed_content(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "link.html"
            target.write_text(
                '<a href="http://example.com/documentacao">Documentação externa</a>\n',
                encoding="utf-8",
            )
            result = scan_file(target, scan_mode="deep")

        self.assertNotIn("Mixed Content", {finding.vuln_type for finding in result["findings"]})

    def test_local_http_asset_is_suppressed_in_static_code_review(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "dev.html"
            target.write_text(
                '<script src="http://localhost:3000/app.js"></script>\n',
                encoding="utf-8",
            )
            result = scan_file(target, scan_mode="deep")

        self.assertNotIn("Mixed Content", {finding.vuln_type for finding in result["findings"]})

    def test_postmessage_sender_only_does_not_trigger_insecure_postmessage(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "sender.js"
            target.write_text(
                "otherWindow.postMessage({ status: 'ok' }, 'https://portal.example.test');\n",
                encoding="utf-8",
            )
            result = scan_file(target, scan_mode="deep")

        self.assertNotIn("Insecure postMessage", {finding.vuln_type for finding in result["findings"]})

    def test_login_route_without_auth_does_not_trigger_broken_authentication(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "login_app.py"
            target.write_text(
                "\n".join(
                    [
                        "from flask import Flask, request",
                        "app = Flask(__name__)",
                        "@app.route('/login', methods=['POST'])",
                        "def login():",
                        "    return request.form.get('username', '')",
                    ]
                ),
                encoding="utf-8",
            )
            result = scan_file(target, scan_mode="deep")

        finding_types = {finding.vuln_type for finding in result["findings"]}
        self.assertNotIn("Broken Authentication", finding_types)
        self.assertIn("Unrestricted Resource Consumption", finding_types)

    def test_baseline_marks_known_findings_and_new_score(self):
        first_result = scan_file(SAMPLES / "vulnerable_script.js", scan_mode="deep")
        first_fingerprint = first_result["findings"][0].fingerprint

        with TemporaryDirectory() as temp_dir:
            baseline_path = Path(temp_dir) / "baseline.json"
            baseline_path.write_text(json.dumps({"fingerprints": [first_fingerprint]}), encoding="utf-8")
            result = scan_file(SAMPLES / "vulnerable_script.js", scan_mode="deep", baseline_path=baseline_path)

        statuses = {finding.baseline_status for finding in result["findings"]}
        self.assertIn("known", statuses)
        self.assertIn("new", statuses)
        self.assertEqual(result["metadata"]["baseline_by_status"]["known"], 1)
        self.assertLess(result["metadata"]["new_findings_count"], len(result["findings"]))

    def test_current_owasp_style_python_rules_detect_crypto_tls_upload_and_exposure(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "modern_risks.py"
            target.write_text(
                "\n".join(
                    [
                        "import hashlib, random, requests",
                        "from flask import request, jsonify, make_response",
                        "token = str(random.randint(100000, 999999))",
                        "digest = hashlib.md5(token.encode()).hexdigest()",
                        "requests.get(request.args.get('url'), verify=False)",
                        "def upload():",
                        "    file = request.files['file']",
                        "    file.save('/tmp/' + file.filename)",
                        "def expose(user):",
                        "    return jsonify(user.__dict__)",
                        "def cookie():",
                        "    response = make_response('ok')",
                        "    response.set_cookie('session', token)",
                        "    return response",
                    ]
                ),
                encoding="utf-8",
            )

            result = scan_file(target, scan_mode="deep")

        finding_types = {finding.vuln_type for finding in result["findings"]}
        self.assertIn("Insecure Randomness", finding_types)
        self.assertIn("Weak Cryptography", finding_types)
        self.assertIn("TLS Verification Disabled", finding_types)
        self.assertIn("Excessive Data Exposure", finding_types)
        self.assertIn("Insecure Cookie", finding_types)

    def test_upload_route_without_validation_is_flagged(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "upload_app.py"
            target.write_text(
                "\n".join(
                    [
                        "from flask import Flask, request",
                        "app = Flask(__name__)",
                        "@app.route('/upload', methods=['POST'])",
                        "def upload():",
                        "    file = request.files['file']",
                        "    file.save('/var/www/uploads/' + file.filename)",
                        "    return 'ok'",
                    ]
                ),
                encoding="utf-8",
            )

            result = scan_file(target, scan_mode="deep")

        finding_types = {finding.vuln_type for finding in result["findings"]}
        self.assertIn("Unrestricted File Upload", finding_types)

    def test_current_owasp_style_frontend_rules_detect_cookie_crypto_and_randomness(self):
        with TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "frontend.html"
            target.write_text(
                "\n".join(
                    [
                        "<script>",
                        "const sessionToken = Math.random().toString(36);",
                        "const digest = CryptoJS.MD5(sessionToken);",
                        "document.cookie = 'session=' + sessionToken;",
                        "</script>",
                    ]
                ),
                encoding="utf-8",
            )

            result = scan_file(target, scan_mode="deep")

        finding_types = {finding.vuln_type for finding in result["findings"]}
        self.assertIn("Insecure Randomness", finding_types)
        self.assertIn("Weak Cryptography", finding_types)
        self.assertIn("Insecure Cookie", finding_types)


if __name__ == "__main__":
    unittest.main()
