import unittest
from unittest.mock import Mock, patch

from core.url_audit import (
    URL_AUDIT_VULNERABILITY_TYPES,
    UrlAuditError,
    UrlAuditOptions,
    audit_url,
    fetch_public_resource,
)
from core.vulnerability_db import get_vulnerability


class UrlAuditTests(unittest.TestCase):

    def test_url_audit_rules_are_registered_in_vulnerability_catalog(self):
        for vulnerability_type in URL_AUDIT_VULNERABILITY_TYPES:
            with self.subTest(vulnerability_type=vulnerability_type):
                self.assertTrue(get_vulnerability(vulnerability_type))

    def test_passive_audit_tracks_redirects_and_sensitive_frontend_flows(self):
        responses = {
            "https://example.test/login": {
                "url": "https://example.test/login",
                "status": 302,
                "headers": {"location": "/signin"},
                "set_cookies": [],
                "body": b"",
            },
            "https://example.test/signin": {
                "url": "https://example.test/signin",
                "status": 200,
                "headers": {"content-type": "text/html; charset=utf-8"},
                "set_cookies": ["session=opaque; Path=/; SameSite=Lax"],
                "body": b"""
                    <form method="get" action="https://identity.example.test/auth">
                        <input type="password" name="password">
                    </form>
                    <script src="/static/app.js"></script>
                    <script src="https://cdn.example.test/vendor.js"></script>
                """,
            },
            "https://example.test/static/app.js": {
                "url": "https://example.test/static/app.js",
                "status": 200,
                "headers": {"content-type": "application/javascript"},
                "set_cookies": [],
                "body": b"""
                    const params = new URLSearchParams({password: userInput});
                    localStorage.setItem('token', sessionToken);
                    fetch('http://api.example.test/login', {body: JSON.stringify({password: userInput})});
                    //# sourceMappingURL=app.js.map
                    window.location = location.search;
                """,
            },
        }

        def fetcher(url, **_kwargs):
            return responses[url]

        result = audit_url(
            "https://example.test/login",
            allow_private_network=True,
            fetcher=fetcher,
        )
        finding_types = {finding.vuln_type for finding in result["findings"]}
        audit_metadata = result["metadata"]["url_audit"]

        self.assertIn("Sensitive Data in URL", finding_types)
        self.assertIn("Sensitive Data to External Origin", finding_types)
        self.assertIn("Insecure Sensitive Data Transport", finding_types)
        self.assertIn("Insecure Client-Side Storage", finding_types)
        self.assertIn("Third-Party Script Without Integrity", finding_types)
        self.assertIn("Exposed Source Map", finding_types)
        self.assertIn("Client-Side Open Redirect Risk", finding_types)
        self.assertEqual(audit_metadata["final_url"], "https://example.test/signin")
        self.assertEqual(len(audit_metadata["redirect_chain"]), 2)
        self.assertEqual(audit_metadata["assets_fetched"], 1)
        self.assertFalse(audit_metadata["executed_javascript"])
        self.assertFalse(audit_metadata["submitted_forms"])
        self.assertFalse(audit_metadata["captured_sensitive_values"])

    def test_private_network_is_blocked_without_explicit_opt_in(self):
        with self.assertRaises(UrlAuditError):
            audit_url("http://127.0.0.1:8080", fetcher=lambda *_args, **_kwargs: {})

    def test_default_fetch_pins_connection_to_validated_public_address(self):
        class FakeResponse:
            status = 200

            def getheaders(self):
                return [("Content-Type", "text/html"), ("Set-Cookie", "session=opaque")]

            def read(self, _limit):
                return b"<html></html>"

        class FakeConnection:
            def __init__(self):
                self.request_args = None
                self.closed = False

            def request(self, method, target, headers):
                self.request_args = (method, target, headers)

            def getresponse(self):
                return FakeResponse()

            def close(self):
                self.closed = True

        connection = FakeConnection()
        factory = Mock(return_value=connection)
        addresses = [(2, 1, 6, "", ("8.8.8.8", 443, 0, 0))]

        with patch("core.url_audit.socket.getaddrinfo", return_value=addresses):
            response = fetch_public_resource(
                "https://audit.example.test/login?next=home",
                timeout=5,
                max_response_bytes=1024,
                connection_factory=factory,
            )

        self.assertEqual(factory.call_args.args[1], "8.8.8.8")
        self.assertEqual(connection.request_args[0:2], ("GET", "/login?next=home"))
        self.assertEqual(connection.request_args[2]["Host"], "audit.example.test")
        self.assertTrue(connection.closed)
        self.assertEqual(response["set_cookies"], ["session=opaque"])

    def test_default_fetch_rejects_private_resolution_before_connection(self):
        factory = Mock()
        addresses = [(2, 1, 6, "", ("127.0.0.1", 80, 0, 0))]

        with patch("core.url_audit.socket.getaddrinfo", return_value=addresses):
            with self.assertRaises(UrlAuditError):
                fetch_public_resource(
                    "http://audit.example.test/",
                    timeout=5,
                    max_response_bytes=1024,
                    connection_factory=factory,
                )

        factory.assert_not_called()

    def test_malformed_url_literal_in_javascript_does_not_stop_audit(self):
        responses = {
            "https://example.test/index.html": {
                "url": "https://example.test/index.html",
                "status": 200,
                "headers": {"content-type": "text/html"},
                "set_cookies": [],
                "body": b"<script src='/static/app.js'></script>",
            },
            "https://example.test/static/app.js": {
                "url": "https://example.test/static/app.js",
                "status": 200,
                "headers": {"content-type": "application/javascript"},
                "set_cookies": [],
                "body": b"""
                    const password = userInput;
                    fetch('http://[broken', {body: password});
                    fetch('http://api.example.test/login', {body: password});
                """,
            },
        }

        result = audit_url(
            "https://example.test/index.html",
            allow_private_network=True,
            fetcher=lambda url, **_kwargs: responses[url],
        )

        finding_types = {finding.vuln_type for finding in result["findings"]}
        self.assertIn("Insecure Sensitive Data Transport", finding_types)
        self.assertEqual(result["metadata"]["url_audit"]["assets_fetched"], 1)

    def test_ast_analysis_detects_multiline_fetch_and_client_redirect(self):
        responses = {
            "https://example.test/index.html": {
                "url": "https://example.test/index.html",
                "status": 200,
                "headers": {"content-type": "text/html"},
                "set_cookies": [],
                "body": b"<script src='/static/app.js'></script>",
            },
            "https://example.test/static/app.js": {
                "url": "https://example.test/static/app.js",
                "status": 200,
                "headers": {"content-type": "application/javascript"},
                "set_cookies": [],
                "body": b"""
                    fetch(
                        'http://api.example.test/login',
                        {body: JSON.stringify({password: userInput})}
                    );
                    window.location.assign(
                        location.search
                    );
                """,
            },
        }

        result = audit_url(
            "https://example.test/index.html",
            allow_private_network=True,
            fetcher=lambda url, **_kwargs: responses[url],
        )

        finding_types = {finding.vuln_type for finding in result["findings"]}
        self.assertIn("Insecure Sensitive Data Transport", finding_types)
        self.assertIn("Client-Side Open Redirect Risk", finding_types)
        self.assertEqual(result["metadata"]["url_audit"]["options"]["profile"], "passive-frontend-v2")

    def test_query_values_are_not_preserved_in_url_audit_metadata(self):
        response = {
            "url": "https://example.test/index.html?token=secret-value",
            "status": 200,
            "headers": {"content-type": "text/html"},
            "set_cookies": [],
            "body": b"<html><body></body></html>",
        }
        result = audit_url(
            "https://example.test/index.html?token=secret-value",
            allow_private_network=True,
            fetcher=lambda *_args, **_kwargs: response,
        )

        recorded_url = result["metadata"]["url_audit"]["requested_url"]
        self.assertIn("token=***", recorded_url)
        self.assertNotIn("secret-value", recorded_url)

    def test_direct_header_gap_is_treated_as_direct_evidence(self):
        response = {
            "url": "https://example.test/index.html",
            "status": 200,
            "headers": {"content-type": "text/html"},
            "set_cookies": [],
            "body": b"<html><body></body></html>",
        }
        result = audit_url(
            "https://example.test/index.html",
            allow_private_network=True,
            fetcher=lambda *_args, **_kwargs: response,
        )

        finding = next(finding for finding in result["findings"] if finding.vuln_type == "Missing Content Security Policy")
        self.assertEqual(finding.validation_status, "likely_true_positive")

    def test_missing_csp_is_not_reported_for_non_html_content(self):
        response = {
            "url": "https://example.test/data.json",
            "status": 200,
            "headers": {"content-type": "application/json"},
            "set_cookies": [],
            "body": b'{"status":"ok"}',
        }
        result = audit_url(
            "https://example.test/data.json",
            allow_private_network=True,
            fetcher=lambda *_args, **_kwargs: response,
        )

        self.assertNotIn("Missing Content Security Policy", {finding.vuln_type for finding in result["findings"]})

    def test_non_sensitive_response_cookie_is_ignored(self):
        response = {
            "url": "https://example.test/index.html",
            "status": 200,
            "headers": {"content-type": "text/html"},
            "set_cookies": ["theme=dark; Path=/"],
            "body": b"<html><body></body></html>",
        }
        result = audit_url(
            "https://example.test/index.html",
            allow_private_network=True,
            fetcher=lambda *_args, **_kwargs: response,
        )

        self.assertNotIn("Insecure Cookie", {finding.vuln_type for finding in result["findings"]})

    def test_shared_options_produce_identical_results_for_cli_and_dashboard(self):
        response = {
            "url": "https://example.test/index.html",
            "status": 200,
            "headers": {"content-type": "text/html"},
            "set_cookies": [],
            "body": b"<form method='get'><input type='password' name='password'></form>",
        }
        cli_options = UrlAuditOptions(
            timeout=12,
            max_redirects=4,
            max_assets=20,
            max_response_bytes=512 * 1024,
            include_third_party_assets=False,
            allow_private_network=True,
        )
        dashboard_options = UrlAuditOptions(
            timeout=12,
            max_redirects=4,
            max_assets=20,
            max_response_bytes=512 * 1024,
            include_third_party_assets=False,
            allow_private_network=True,
        )

        cli_result = audit_url("https://example.test/index.html", options=cli_options, fetcher=lambda *_args, **_kwargs: response.copy())
        dashboard_result = audit_url("https://example.test/index.html", options=dashboard_options, fetcher=lambda *_args, **_kwargs: response.copy())

        self.assertEqual(
            [finding.to_dict() for finding in cli_result["findings"]],
            [finding.to_dict() for finding in dashboard_result["findings"]],
        )
        self.assertEqual(
            cli_result["metadata"]["url_audit"]["options"],
            dashboard_result["metadata"]["url_audit"]["options"],
        )

    def test_passive_surface_inventory_discovers_related_hosts_and_routes(self):
        responses = {
            "https://example.test/app": {
                "url": "https://example.test/app",
                "status": 200,
                "headers": {
                    "content-type": "text/html; charset=utf-8",
                    "server": "cloudflare",
                    "x-powered-by": "Next.js",
                },
                "set_cookies": [],
                "body": b"""
                    <a href="/admin">Admin</a>
                    <a href="/docs">Docs</a>
                    <a href="/api/session">API</a>
                    <form method="post" action="https://identity.example.test/login">
                        <input type="password" name="password">
                    </form>
                    <script src="/static/app.js"></script>
                """,
            },
            "https://example.test/static/app.js": {
                "url": "https://example.test/static/app.js",
                "status": 200,
                "headers": {"content-type": "application/javascript"},
                "set_cookies": [],
                "body": b"""
                    fetch('/api/session', {method: 'GET'});
                    fetch('https://api.example.test/v1/login', {body: JSON.stringify({password: userInput})});
                    //# sourceMappingURL=app.js.map
                """,
            },
            "https://example.test/robots.txt": {
                "url": "https://example.test/robots.txt",
                "status": 200,
                "headers": {"content-type": "text/plain"},
                "set_cookies": [],
                "body": b"Disallow: /admin\nSitemap: https://example.test/sitemap.xml\n",
            },
            "https://example.test/sitemap.xml": {
                "url": "https://example.test/sitemap.xml",
                "status": 200,
                "headers": {"content-type": "application/xml"},
                "set_cookies": [],
                "body": b"""
                    <urlset>
                        <url><loc>https://example.test/login</loc></url>
                        <url><loc>https://docs.example.test/swagger</loc></url>
                    </urlset>
                """,
            },
            "https://example.test/manifest.json": {
                "url": "https://example.test/manifest.json",
                "status": 200,
                "headers": {"content-type": "application/json"},
                "set_cookies": [],
                "body": b'{"start_url": "/dashboard", "scope": "/"}',
            },
            "https://example.test/.well-known/security.txt": {
                "url": "https://example.test/.well-known/security.txt",
                "status": 200,
                "headers": {"content-type": "text/plain"},
                "set_cookies": [],
                "body": b"Policy: https://security.example.test/policy\n",
            },
        }

        result = audit_url(
            "https://example.test/app",
            allow_private_network=True,
            fetcher=lambda url, **_kwargs: responses[url],
        )

        surface = result["metadata"]["url_audit"]["surface_inventory"]
        route_urls = {route["url"] for route in surface["routes"]}
        signal_titles = {signal["title"] for signal in surface["exposure_signals"]}
        fingerprints = set(surface["technology_fingerprints"])

        self.assertIn("identity.example.test", surface["subdomains"])
        self.assertIn("api.example.test", surface["subdomains"])
        self.assertIn("https://example.test/admin", route_urls)
        self.assertIn("https://example.test/login", route_urls)
        self.assertTrue(any(route["category"] == "api" for route in surface["routes"]))
        self.assertGreaterEqual(surface["counts"]["passive_resources"], 4)
        self.assertIn("Área administrativa aparente", signal_titles)
        self.assertIn("Superfície de API observada", signal_titles)
        self.assertIn("Server: cloudflare", fingerprints)
        self.assertIn("X-Powered-By: Next.js", fingerprints)

    def test_public_enrichment_can_add_subdomains_without_breaking_main_audit(self):
        responses = {
            "https://example.test/app": {
                "url": "https://example.test/app",
                "status": 200,
                "headers": {"content-type": "text/html"},
                "set_cookies": [],
                "body": b"<html><body>ok</body></html>",
            },
        }
        enrichment_response = {
            "url": "https://crt.sh/?q=%25.example.test&output=json",
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": b"""
                [
                    {"name_value": "api.example.test\\nauth.example.test"},
                    {"name_value": "*.docs.example.test"},
                    {"name_value": "api.example.test"}
                ]
            """,
        }
        options = UrlAuditOptions(enable_public_enrichment=True, allow_private_network=True, max_enriched_hosts=5)

        result = audit_url(
            "https://example.test/app",
            options=options,
            fetcher=lambda url, **_kwargs: responses[url],
            enrichment_fetcher=lambda *_args, **_kwargs: enrichment_response,
        )

        surface = result["metadata"]["url_audit"]["surface_inventory"]
        signals = {signal["title"] for signal in surface["exposure_signals"]}

        self.assertEqual(surface["public_subdomains"], ["api.example.test", "auth.example.test", "docs.example.test"])
        self.assertEqual(surface["counts"]["public_subdomains"], 3)
        self.assertEqual(surface["public_enrichment"][0]["kind"], "crt_sh")
        self.assertTrue(any(signal.startswith("Subdom") for signal in signals))

    def test_technology_enrichment_extracts_framework_and_build_hints(self):
        responses = {
            "https://example.test/app": {
                "url": "https://example.test/app",
                "status": 200,
                "headers": {"content-type": "text/html"},
                "set_cookies": [],
                "body": b"""
                    <html>
                        <head>
                            <meta name="generator" content="WordPress 6.5">
                            <script>window.__NEXT_DATA__ = {};</script>
                            <script src="/_next/static/chunks/main.js"></script>
                        </head>
                        <body id="__next"></body>
                    </html>
                """,
            },
            "https://example.test/_next/static/chunks/main.js": {
                "url": "https://example.test/_next/static/chunks/main.js",
                "status": 200,
                "headers": {"content-type": "application/javascript"},
                "set_cookies": [],
                "body": b"""
                    self.webpackChunk_N_E = self.webpackChunk_N_E || [];
                    import "/@vite/client";
                    ReactDOM.render(app);
                """,
            },
        }

        result = audit_url(
            "https://example.test/app",
            allow_private_network=True,
            fetcher=lambda url, **_kwargs: responses[url],
        )

        fingerprints = set(result["metadata"]["url_audit"]["surface_inventory"]["technology_fingerprints"])
        self.assertIn("Framework hint: Next.js", fingerprints)
        self.assertIn("CMS hint: WordPress", fingerprints)
        self.assertIn("Generator: WordPress 6.5", fingerprints)
        self.assertIn("Build hint: Webpack", fingerprints)
        self.assertIn("Build hint: Vite", fingerprints)
