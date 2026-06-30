import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hermes_cli


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = PROJECT_ROOT / "samples"


class HermesCliTests(unittest.TestCase):

    def test_json_scan_writes_to_stdout_and_returns_zero(self):
        stdout = io.StringIO()

        with contextlib.redirect_stdout(stdout):
            exit_code = hermes_cli.main([
                "scan",
                str(SAMPLES / "vulnerable_script.js"),
                "--format",
                "json",
            ])

        payload = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertIn("metadata", payload)
        self.assertIn("findings", payload)
        self.assertGreater(len(payload["findings"]), 0)

    def test_csv_scan_can_write_to_output_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "hermes_report.csv"
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = hermes_cli.main([
                    "scan",
                    str(SAMPLES / "vulnerable_script.js"),
                    "--format",
                    "csv",
                    "--output",
                    str(output_path),
                ])

            csv_data = output_path.read_text(encoding="utf-8")

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertTrue(csv_data.startswith("type,category,severity"))
        self.assertIn("DOM XSS", csv_data)

    def test_html_scan_can_write_to_output_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "hermes_report.html"
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = hermes_cli.main([
                    "scan",
                    str(SAMPLES / "vulnerable_script.js"),
                    "--format",
                    "html",
                    "--output",
                    str(output_path),
                ])

            html = output_path.read_text(encoding="utf-8")

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertIn("<!doctype html>", html)
        self.assertIn("Hermes SAST Report", html)

    def test_output_without_extension_gets_format_extension(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_stem = Path(temp_dir) / "hermes_report"
            expected_output = Path(temp_dir) / "hermes_report.html"
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = hermes_cli.main([
                    "scan",
                    str(SAMPLES / "vulnerable_script.js"),
                    "--format",
                    "html",
                    "--output",
                    str(output_stem),
                ])

            html = expected_output.read_text(encoding="utf-8")

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertIn("<!doctype html>", html)
        self.assertIn("Export complete", stdout.getvalue())
        self.assertIn(expected_output.resolve().as_uri(), stdout.getvalue())

    def test_sarif_scan_can_write_code_scanning_shape(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "hermes_report.sarif"
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = hermes_cli.main([
                    "scan",
                    str(SAMPLES / "sample.diff"),
                    "--format",
                    "sarif",
                    "--output",
                    str(output_path),
                ])

            sarif = json.loads(output_path.read_text(encoding="utf-8"))

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "Hermes SAST")
        self.assertTrue(sarif["runs"][0]["tool"]["driver"]["rules"])
        self.assertTrue(sarif["runs"][0]["results"])
        first_result = sarif["runs"][0]["results"][0]
        self.assertIn("ruleId", first_result)
        self.assertIn("locations", first_result)
        self.assertTrue(first_result["properties"]["introduced_in_diff"])

    def test_fail_on_high_returns_gate_failure_for_high_findings(self):
        with contextlib.redirect_stdout(io.StringIO()):
            exit_code = hermes_cli.main([
                "scan",
                str(SAMPLES / "sample.diff"),
                "--fail-on",
                "high",
            ])

        self.assertEqual(exit_code, hermes_cli.EXIT_GATE_FAILED)

    def test_fail_on_critical_passes_when_only_lower_findings_exist(self):
        diff_text = """diff --git a/app.js b/app.js
--- a/app.js
+++ b/app.js
@@ -1,2 +1,3 @@
+fetch("http://example.com")
"""
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "mixed-content.diff"
            diff_path.write_text(diff_text, encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()):
                exit_code = hermes_cli.main([
                    "scan",
                    str(diff_path),
                    "--fail-on",
                    "critical",
                ])

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)

    def test_missing_path_returns_operational_error(self):
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            exit_code = hermes_cli.main([
                "scan",
                str(SAMPLES / "missing.py"),
            ])

        self.assertEqual(exit_code, hermes_cli.EXIT_OPERATIONAL_ERROR)
        self.assertIn("Caminho não encontrado", stderr.getvalue())

    def test_diff_flag_scans_non_diff_extension_as_diff(self):
        diff_text = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,2 +1,3 @@
+api_key = "demo-secret-key"
"""
        with tempfile.TemporaryDirectory() as temp_dir:
            diff_path = Path(temp_dir) / "change.patch"
            diff_path.write_text(diff_text, encoding="utf-8")
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = hermes_cli.main([
                    "scan",
                    str(diff_path),
                    "--diff",
                ])

        payload = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertEqual(payload["metadata"]["introduced_findings_count"], 1)
        self.assertTrue(payload["findings"][0]["introduced_in_diff"])

    def test_directory_scan_exposes_incremental_cache_metadata(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            cache_path = root / "cache.json"
            (root / "app.py").write_text("import os\nos.system(input())\n", encoding="utf-8")
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = hermes_cli.main([
                    "scan",
                    str(root),
                    "--cache-path",
                    str(cache_path),
                    "--max-file-size-mb",
                    "1",
                ])

        payload = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertEqual(payload["metadata"]["incremental_cache"]["misses"], 1)
        self.assertEqual(payload["metadata"]["scan_manifest"]["candidate_files"], 1)

    def test_url_command_exposes_passive_audit_flags(self):
        parser = hermes_cli.build_parser()
        args = parser.parse_args([
            "url",
            "https://example.com",
            "--max-assets",
            "5",
            "--include-third-party-assets",
            "--expand-public-surface",
        ])

        self.assertEqual(args.command, "url")
        self.assertEqual(args.max_assets, 5)
        self.assertTrue(args.include_third_party_assets)
        self.assertTrue(args.expand_public_surface)

    def test_url_command_defaults_match_shared_audit_profile(self):
        parser = hermes_cli.build_parser()
        args = parser.parse_args(["url", "https://example.com"])

        self.assertEqual(args.timeout, hermes_cli.DEFAULT_URL_AUDIT_OPTIONS.timeout)
        self.assertEqual(args.max_redirects, hermes_cli.DEFAULT_URL_AUDIT_OPTIONS.max_redirects)
        self.assertEqual(args.max_assets, hermes_cli.DEFAULT_URL_AUDIT_OPTIONS.max_assets)
        self.assertEqual(args.max_response_kb * 1024, hermes_cli.DEFAULT_URL_AUDIT_OPTIONS.max_response_bytes)
        self.assertFalse(args.expand_public_surface)
        self.assertEqual(args.public_timeout, hermes_cli.DEFAULT_URL_AUDIT_OPTIONS.public_enrichment_timeout)
        self.assertEqual(args.max_public_hosts, hermes_cli.DEFAULT_URL_AUDIT_OPTIONS.max_enriched_hosts)

    def test_github_actions_workflow_generates_reports_before_gate(self):
        workflow_path = PROJECT_ROOT / ".github" / "workflows" / "hermes-sast.yml"
        workflow = workflow_path.read_text(encoding="utf-8")

        self.assertIn("python hermes_cli.py scan reports/hermes_pr.diff --format json", workflow)
        self.assertIn("python hermes_cli.py scan reports/hermes_pr.diff --format html", workflow)
        self.assertIn("python hermes_cli.py scan reports/hermes_pr.diff --format sarif", workflow)
        self.assertIn("github/codeql-action/upload-sarif", workflow)
        self.assertIn("python hermes_cli.py scan reports/hermes_pr.diff --fail-on high", workflow)

    def test_interactive_mode_saves_html_report_and_returns_zero(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_stem = Path(temp_dir) / "interactive"
            output_path = Path(temp_dir) / "interactive.html"
            answers = iter([
                "",
                str(SAMPLES / "vulnerable_script.js"),
                "",
                "",
                str(output_stem),
                "",
            ])
            stdout = io.StringIO()

            with patch("builtins.input", lambda _prompt: next(answers)):
                with contextlib.redirect_stdout(stdout):
                    exit_code = hermes_cli.main(["interactive", "--no-color"])

            html = output_path.read_text(encoding="utf-8")

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertIn("<!doctype html>", html)
        self.assertIn("Scan summary", stdout.getvalue())
        self.assertIn(output_path.resolve().as_uri(), stdout.getvalue())
        self.assertIn("Gate aprovado", stdout.getvalue())

    def test_interactive_mode_returns_gate_failure_for_diff(self):
        answers = iter([
            "",
            str(SAMPLES / "sample.diff"),
            "",
            "none",
            "high",
        ])
        stdout = io.StringIO()

        with patch("builtins.input", lambda _prompt: next(answers)):
            with contextlib.redirect_stdout(stdout):
                exit_code = hermes_cli.main(["interactive", "--no-color"])

        self.assertEqual(exit_code, hermes_cli.EXIT_GATE_FAILED)
        self.assertIn("Gate falhou", stdout.getvalue())

    def test_interactive_mode_accepts_help_and_backslash_suggestions(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_stem = Path(temp_dir) / "interactive_help"
            output_path = Path(temp_dir) / "interactive_help.html"
            answers = iter([
                "\\",
                "/help",
                "",
                str(SAMPLES / "vulnerable_script.js"),
                "/formats",
                "",
                "",
                str(output_stem),
                "/gates",
                "",
            ])
            stdout = io.StringIO()

            with patch("builtins.input", lambda _prompt: next(answers)):
                with contextlib.redirect_stdout(stdout):
                    exit_code = hermes_cli.main(["interactive", "--no-color"])

            output = stdout.getvalue()
            output_exists = output_path.exists()

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertTrue(output_exists)
        self.assertIn("Comandos disponíveis", output)
        self.assertIn("Atalhos do modo interativo", output)
        self.assertIn("Formatos de relatório", output)
        self.assertIn("Gates de severidade", output)

    def test_interactive_mode_quit_shortcut_exits_cleanly(self):
        answers = iter(["q"])
        stdout = io.StringIO()

        with patch("builtins.input", lambda _prompt: next(answers)):
            with contextlib.redirect_stdout(stdout):
                exit_code = hermes_cli.main(["interactive", "--no-color"])

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertIn("Hermes encerrado", stdout.getvalue())

    def test_run_alias_opens_interactive_mode(self):
        answers = iter(["q"])
        stdout = io.StringIO()

        with patch("builtins.input", lambda _prompt: next(answers)):
            with contextlib.redirect_stdout(stdout):
                exit_code = hermes_cli.main(["run", "--no-color"])

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertIn("Welcome to Hermes SAST", stdout.getvalue())

    def test_empty_args_open_interactive_mode(self):
        answers = iter(["q"])
        stdout = io.StringIO()

        with patch("builtins.input", lambda _prompt: next(answers)):
            with contextlib.redirect_stdout(stdout):
                exit_code = hermes_cli.main([])

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertIn("Welcome to Hermes SAST", stdout.getvalue())
        self.assertIn("/\\__\\", stdout.getvalue())
        self.assertIn("Menu principal", stdout.getvalue())
        self.assertNotIn("Mini menu", stdout.getvalue())

    def test_interactive_mode_validates_target_and_choice_alternatives(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_stem = Path(temp_dir) / "validated"
            output_path = Path(temp_dir) / "validated.html"
            answers = iter([
                "endereco",
                "1",
                str(SAMPLES / "missing.js"),
                str(SAMPLES / "vulnerable_script.js"),
                "turbo",
                "2",
                "banana",
                "html",
                str(output_stem),
                "danger",
                "none",
            ])
            stdout = io.StringIO()

            with patch("builtins.input", lambda _prompt: next(answers)):
                with contextlib.redirect_stdout(stdout):
                    exit_code = hermes_cli.main(["interactive", "--no-color"])

            output = stdout.getvalue()
            output_exists = output_path.exists()

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertTrue(output_exists)
        self.assertIn("Caminho não encontrado", output)
        self.assertIn("Opção inválida: turbo", output)
        self.assertIn("Opção inválida: banana", output)
        self.assertIn("Escolha um número", output)

    def test_interactive_mode_can_audit_url_with_shared_options(self):
        answers = iter([
            "2",
            "ftp://example.com",
            "https://example.com/login",
            "",
            "",
            "",
            "none",
        ])
        stdout = io.StringIO()
        url_result = {
            "findings": [],
            "metadata": {
                "findings_by_severity": {},
                "highest_severity": "NONE",
                "risk_score": 0,
                "total_files_scanned": 1,
            },
        }

        with patch("builtins.input", lambda _prompt: next(answers)):
            with patch("hermes_cli.audit_url", return_value=url_result) as audit_url:
                with contextlib.redirect_stdout(stdout):
                    exit_code = hermes_cli.main(["interactive", "--no-color"])

        options = audit_url.call_args.kwargs["options"]
        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertEqual(audit_url.call_args.args[0], "https://example.com/login")
        self.assertFalse(options.include_third_party_assets)
        self.assertFalse(options.allow_private_network)
        self.assertTrue(options.enable_public_enrichment)
        self.assertIn("URL HTTP(S)", stdout.getvalue())
        self.assertNotIn("deve falhar o comando", stdout.getvalue())

    def test_interactive_url_audit_exports_html_report(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_stem = Path(temp_dir) / "url_audit"
            output_path = Path(temp_dir) / "url_audit.html"
            answers = iter([
                "2",
                "https://example.com",
                "",
                "",
                "",
                "",
                str(output_stem),
            ])
            stdout = io.StringIO()
            url_result = {
                "findings": [],
                "metadata": {
                    "findings_by_severity": {},
                    "highest_severity": "NONE",
                    "risk_score": 0,
                    "total_files_scanned": 1,
                },
            }

            with patch("builtins.input", lambda _prompt: next(answers)):
                with patch("hermes_cli.audit_url", return_value=url_result):
                    with contextlib.redirect_stdout(stdout):
                        exit_code = hermes_cli.main(["interactive", "--no-color"])

            html = output_path.read_text(encoding="utf-8")

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertIn("<!doctype html>", html)
        self.assertIn(output_path.resolve().as_uri(), stdout.getvalue())
        self.assertNotIn("deve falhar o comando", stdout.getvalue())

    def test_url_command_prints_surface_inventory_summary_on_export(self):
        url_result = {
            "findings": [],
            "metadata": {
                "findings_by_severity": {},
                "highest_severity": "NONE",
                "risk_score": 0,
                "total_files_scanned": 1,
                "url_audit": {
                    "surface_inventory": {
                        "attack_surface_score": 48,
                        "attack_surface_posture": "Moderada",
                        "subdomains": ["api.example.com", "auth.example.com"],
                        "exposure_signals": [{"title": "Superfície de API observada"}],
                        "counts": {
                            "related_hosts": 2,
                            "routes": 6,
                            "external_origins": 1,
                            "passive_resources": 3,
                        },
                    }
                },
            },
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "url_report.json"
            stdout = io.StringIO()

            with patch("hermes_cli.audit_url", return_value=url_result):
                with contextlib.redirect_stdout(stdout):
                    exit_code = hermes_cli.main([
                        "url",
                        "https://example.com",
                        "--format",
                        "json",
                        "--output",
                        str(output_path),
                    ])

        output = stdout.getvalue()
        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertIn("Attack surface passiva", output)
        self.assertIn("Hosts relacionados", output)
        self.assertIn("Superfície de API observada", output)

    def test_interactive_dependency_audit_requires_explicit_consent(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            answers = iter(["3", temp_dir, ""])
            stdout = io.StringIO()

            with patch("builtins.input", lambda _prompt: next(answers)):
                with patch("hermes_cli.audit_dependencies") as audit_dependencies:
                    with contextlib.redirect_stdout(stdout):
                        exit_code = hermes_cli.main(["interactive", "--no-color"])

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        audit_dependencies.assert_not_called()
        self.assertIn("Nenhum dado foi enviado", stdout.getvalue())

    def test_interactive_dependency_audit_exports_report(self):
        audit = {
            "generated_at": "2026-06-22T00:00:00Z",
            "summary": {
                "components_discovered": 1,
                "components_checked": 1,
                "components_affected": 1,
                "advisories_found": 1,
                "components_skipped": 0,
            },
            "components": [
                {
                    "name": "flask",
                    "version": "3.0.0",
                    "advisories": [
                        {
                            "id": "GHSA-test-1234",
                            "aliases": [],
                            "severity": "HIGH",
                            "summary": "Example advisory.",
                            "url": "https://osv.dev/vulnerability/GHSA-test-1234",
                        }
                    ],
                }
            ],
            "skipped_components": [],
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            output_stem = Path(temp_dir) / "dependency-audit"
            output_path = Path(temp_dir) / "dependency-audit.html"
            answers = iter(["3", temp_dir, "s", "", str(output_stem)])
            stdout = io.StringIO()

            with patch("builtins.input", lambda _prompt: next(answers)):
                with patch("hermes_cli.audit_dependencies", return_value=audit) as audit_dependencies:
                    with contextlib.redirect_stdout(stdout):
                        exit_code = hermes_cli.main(["interactive", "--no-color"])

            html = output_path.read_text(encoding="utf-8")

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertEqual(audit_dependencies.call_count, 1)
        self.assertIn("GHSA-test-1234", html)
        self.assertIn(output_path.resolve().as_uri(), stdout.getvalue())

    def test_pyproject_exposes_hermes_console_script(self):
        pyproject = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")

        self.assertIn('hermes = "hermes_cli:main"', pyproject)

    def test_windows_installer_uses_python_scripts_path_for_shim(self):
        installer = (PROJECT_ROOT / "install-hermes.ps1").read_text(encoding="utf-8")

        self.assertIn("sysconfig.get_path('scripts')", installer)
        self.assertIn("hermes.exe", installer)
        self.assertIn("hermes.cmd", installer)
        self.assertNotIn("shutil.which('hermes')", installer)


if __name__ == "__main__":
    unittest.main()
