import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hermes_cli
from core.dependency_audit import audit_dependencies, render_dependency_audit_html


class DependencyAuditTests(unittest.TestCase):

    def test_audit_queries_only_exact_versions_and_normalizes_advisories(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "requirements.txt").write_text("flask==3.0.0\nrequests>=2.31\n", encoding="utf-8")
            requests_seen = []

            def fetcher(payload, *, timeout):
                requests_seen.extend(payload["queries"])
                self.assertEqual(timeout, 12)
                return {
                    "results": [
                        {
                            "vulns": [
                                {
                                    "id": "GHSA-test-1234",
                                    "aliases": ["CVE-2026-0001"],
                                    "summary": "Example fixed advisory for regression coverage.",
                                    "database_specific": {"severity": "HIGH"},
                                    "published": "2026-01-01T00:00:00Z",
                                    "modified": "2026-01-02T00:00:00Z",
                                }
                            ]
                        }
                    ]
                }

            audit = audit_dependencies(root, timeout=12, fetcher=fetcher)

        self.assertEqual(requests_seen, [{"package": {"name": "flask", "ecosystem": "PyPI"}, "version": "3.0.0"}])
        self.assertEqual(audit["summary"]["components_checked"], 1)
        self.assertEqual(audit["summary"]["components_skipped"], 1)
        self.assertEqual(audit["summary"]["components_affected"], 1)
        advisory = audit["components"][0]["advisories"][0]
        self.assertEqual(advisory["severity"], "HIGH")
        self.assertEqual(advisory["url"], "https://osv.dev/vulnerability/GHSA-test-1234")
        self.assertIn("GHSA-test-1234", render_dependency_audit_html(audit))

    def test_dependency_audit_cli_exports_html_and_can_fail_gate(self):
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
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            output_stem = root / "dependency-audit"
            output_path = root / "dependency-audit.html"
            stdout = io.StringIO()

            with patch("hermes_cli.audit_dependencies", return_value=audit):
                with contextlib.redirect_stdout(stdout):
                    exit_code = hermes_cli.main(
                        ["deps", "audit", str(root), "--output", str(output_stem), "--fail-on", "high"]
                    )

            html = output_path.read_text(encoding="utf-8")

        self.assertEqual(exit_code, hermes_cli.EXIT_GATE_FAILED)
        self.assertIn("GHSA-test-1234", html)
        self.assertIn(output_path.resolve().as_uri(), stdout.getvalue())
        self.assertIn("Gate falhou", stdout.getvalue())

    def test_deps_without_subcommand_explains_how_to_continue(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            exit_code = hermes_cli.main(["deps"])

        self.assertEqual(exit_code, hermes_cli.EXIT_OPERATIONAL_ERROR)
        self.assertIn("hermes deps audit", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
