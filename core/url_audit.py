import http.client
import ipaddress
import socket
import ssl
import re
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, quote, urljoin, urlparse, urlunparse
from urllib.request import Request, urlopen

from bs4 import BeautifulSoup

try:
    import esprima
except ImportError:  # pragma: no cover - legacy installations use the regex fallback
    esprima = None

from core.enrichment import (
    fix_suggestion_for,
    infer_validation,
    is_sensitive_cookie_name,
    rule_id,
    simple_data_flow,
)
from core.finding import Finding
from core.vulnerability_db import get_vulnerability


DEFAULT_TIMEOUT_SECONDS = 10
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_MAX_ASSETS = 30
DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_PUBLIC_ENRICHMENT_TIMEOUT = 3
DEFAULT_MAX_ENRICHED_HOSTS = 20
URL_AUDIT_USER_AGENT = "Hermes-SAST-URL-Audit/0.1 (defensive passive analysis)"
URL_AUDIT_PROFILE = "passive-frontend-v2"
PASSIVE_DISCOVERY_TARGETS = (
    {"kind": "robots", "path": "/robots.txt"},
    {"kind": "sitemap", "path": "/sitemap.xml"},
    {"kind": "manifest", "path": "/manifest.json"},
    {"kind": "securitytxt", "path": "/.well-known/security.txt"},
)
URL_AUDIT_VULNERABILITY_TYPES = {
    "Client-Side Open Redirect Risk",
    "Exposed Source Map",
    "Insecure Client-Side Storage",
    "Insecure Cookie",
    "Insecure Sensitive Data Transport",
    "Missing Content Security Policy",
    "Missing HSTS",
    "Sensitive Data in URL",
    "Sensitive Data to External Origin",
    "Third-Party Script Without Integrity",
    "URL Audit Unsupported Content",
    "Weak Content Security Policy",
}
SENSITIVE_FIELD_PATTERN = re.compile(
    r"\b(password|passwd|pwd|senha|token|access_token|refresh_token|authorization|auth|cpf|card|credit_card)\b",
    re.IGNORECASE,
)
SOURCE_MAP_PATTERN = re.compile(r"(?:#|@)\s*sourceMappingURL\s*=", re.IGNORECASE)
URL_LITERAL_PATTERN = re.compile(r"https?://[^'\"\s)>,]+", re.IGNORECASE)


class UrlAuditError(Exception):
    pass


@dataclass(frozen=True)
class UrlAuditOptions:
    timeout: int = DEFAULT_TIMEOUT_SECONDS
    max_redirects: int = DEFAULT_MAX_REDIRECTS
    max_assets: int = DEFAULT_MAX_ASSETS
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    include_third_party_assets: bool = False
    allow_private_network: bool = False
    enable_public_enrichment: bool = False
    public_enrichment_timeout: int = DEFAULT_PUBLIC_ENRICHMENT_TIMEOUT
    max_enriched_hosts: int = DEFAULT_MAX_ENRICHED_HOSTS

    def validate(self):
        if (
            self.timeout <= 0
            or self.max_redirects < 0
            or self.max_assets < 0
            or self.max_response_bytes <= 0
            or self.public_enrichment_timeout <= 0
            or self.max_enriched_hosts < 0
        ):
            raise UrlAuditError("Os limites do URL Audit precisam ser positivos.")

    def to_metadata(self):
        return {
            "profile": URL_AUDIT_PROFILE,
            "timeout_seconds": self.timeout,
            "max_redirects": self.max_redirects,
            "max_assets": self.max_assets,
            "max_response_bytes": self.max_response_bytes,
            "include_third_party_assets": self.include_third_party_assets,
            "allow_private_network": self.allow_private_network,
            "enable_public_enrichment": self.enable_public_enrichment,
            "public_enrichment_timeout": self.public_enrichment_timeout,
            "max_enriched_hosts": self.max_enriched_hosts,
        }


DEFAULT_URL_AUDIT_OPTIONS = UrlAuditOptions()


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, hostname, peer_ip, port, timeout):
        super().__init__(hostname, port=port, timeout=timeout)
        self.peer_ip = peer_ip

    def connect(self):
        self.sock = socket.create_connection((self.peer_ip, self.port), self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname, peer_ip, port, timeout):
        super().__init__(hostname, port=port, timeout=timeout)
        self.peer_ip = peer_ip

    def connect(self):
        raw_socket = socket.create_connection((self.peer_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)


def audit_url(
    target_url,
    *,
    options=None,
    timeout=None,
    max_redirects=None,
    max_assets=None,
    max_response_bytes=None,
    include_third_party_assets=None,
    allow_private_network=None,
    fetcher=None,
    enable_public_enrichment=None,
    public_enrichment_timeout=None,
    max_enriched_hosts=None,
    enrichment_fetcher=None,
):
    """Passively inspect one public page and its referenced frontend assets.

    The audit only uses GET requests. It never submits forms, follows user actions,
    executes remote JavaScript, or stores credential values, cookies, or request bodies.
    """
    options = options or UrlAuditOptions(
        timeout=DEFAULT_TIMEOUT_SECONDS if timeout is None else timeout,
        max_redirects=DEFAULT_MAX_REDIRECTS if max_redirects is None else max_redirects,
        max_assets=DEFAULT_MAX_ASSETS if max_assets is None else max_assets,
        max_response_bytes=DEFAULT_MAX_RESPONSE_BYTES if max_response_bytes is None else max_response_bytes,
        include_third_party_assets=False if include_third_party_assets is None else include_third_party_assets,
        allow_private_network=False if allow_private_network is None else allow_private_network,
        enable_public_enrichment=False if enable_public_enrichment is None else enable_public_enrichment,
        public_enrichment_timeout=DEFAULT_PUBLIC_ENRICHMENT_TIMEOUT if public_enrichment_timeout is None else public_enrichment_timeout,
        max_enriched_hosts=DEFAULT_MAX_ENRICHED_HOSTS if max_enriched_hosts is None else max_enriched_hosts,
    )
    options.validate()

    if fetcher is None:
        def fetcher(url, *, timeout, max_response_bytes):
            return fetch_public_resource(
                url,
                timeout=timeout,
                max_response_bytes=max_response_bytes,
                allow_private_network=options.allow_private_network,
            )
    redirect_chain, final_response = fetch_with_redirects(
        target_url,
        timeout=options.timeout,
        max_redirects=options.max_redirects,
        max_response_bytes=options.max_response_bytes,
        allow_private_network=options.allow_private_network,
        fetcher=fetcher,
    )
    final_url = final_response["url"]
    html_text = decode_body(final_response)
    findings = analyze_response_headers(final_response)
    assets = []
    skipped_assets = []
    surface_observations = collect_header_observations(final_response, final_url)
    public_subdomains = []
    public_enrichment = []
    technology_markers = []

    if is_html_response(final_response):
        html_findings, asset_targets, html_observations = analyze_html_document(html_text, final_url)
        findings.extend(html_findings)
        surface_observations.extend(html_observations)
        technology_markers.extend(collect_html_technology_markers(html_text))

        for asset in asset_targets[:options.max_assets]:
            if asset["third_party"] and not options.include_third_party_assets:
                skipped_assets.append({"url": safe_url(asset["url"]), "reason": "third_party_disabled"})
                continue

            try:
                validate_url_scope(asset["url"], allow_private_network=options.allow_private_network)
                response = fetcher(asset["url"], timeout=options.timeout, max_response_bytes=options.max_response_bytes)
            except (UrlAuditError, OSError, URLError, HTTPError, ssl.SSLError) as error:
                skipped_assets.append({"url": safe_url(asset["url"]), "reason": str(error)})
                continue

            assets.append(
                {
                    "url": safe_url(response["url"]),
                    "kind": asset["kind"],
                    "third_party": asset["third_party"],
                    "status": response["status"],
                }
            )
            if asset["kind"] == "javascript" and is_javascript_response(response):
                javascript_content = decode_body(response)
                findings.extend(analyze_javascript_asset(javascript_content, response["url"], final_url))
                surface_observations.extend(collect_javascript_observations(javascript_content, response["url"], final_url))
                technology_markers.extend(collect_javascript_technology_markers(javascript_content, response["url"]))
    else:
        findings.append(
            make_finding(
                "URL Audit Unsupported Content",
                final_url,
                0,
                "content_type",
                "A URL final não retornou HTML; análise de frontend não foi iniciada.",
                "LOW",
                "content response",
                "frontend parser",
            )
        )

    passive_resources, passive_observations = discover_passive_surface_resources(
        final_url,
        timeout=options.timeout,
        max_response_bytes=options.max_response_bytes,
        fetcher=fetcher,
        allow_private_network=options.allow_private_network,
    )
    surface_observations.extend(passive_observations)
    if options.enable_public_enrichment:
        public_subdomains, public_enrichment = discover_public_subdomains(
            final_url,
            timeout=options.public_enrichment_timeout,
            limit=options.max_enriched_hosts,
            fetcher=enrichment_fetcher,
        )
    surface_inventory = build_surface_inventory(
        final_url,
        final_response,
        redirect_chain,
        assets,
        passive_resources,
        surface_observations,
        findings,
        html_text=html_text,
        technology_markers=technology_markers,
        public_subdomains=public_subdomains,
        public_enrichment=public_enrichment,
    )

    from hermes_engine import build_result

    result = build_result(findings, url_paths_for_result(final_url, assets), scan_mode="url_audit")
    result["metadata"]["url_audit"] = {
        "requested_url": safe_url(target_url),
        "final_url": safe_url(final_url),
        "redirect_chain": redirect_chain,
        "request_method": "GET only",
        "executed_javascript": False,
        "submitted_forms": False,
        "captured_sensitive_values": False,
        "options": options.to_metadata(),
        "assets_fetched": len(assets),
        "assets_skipped": len(skipped_assets),
        "assets": assets,
        "skipped_assets": skipped_assets,
        "sensitive_flow_findings": sum(1 for finding in findings if "Sensitive Data" in finding.vuln_type),
        "surface_inventory": surface_inventory,
        "public_subdomains_discovered": len(public_subdomains),
    }
    return result


def fetch_with_redirects(
    target_url,
    *,
    timeout,
    max_redirects,
    max_response_bytes,
    allow_private_network,
    fetcher,
):
    current_url = target_url
    redirect_chain = []
    visited = set()

    for _ in range(max_redirects + 1):
        validate_url_scope(current_url, allow_private_network=allow_private_network)
        normalized_url = safe_url(current_url)
        if normalized_url in visited:
            raise UrlAuditError("Loop de redirecionamento detectado.")
        visited.add(normalized_url)

        response = fetcher(current_url, timeout=timeout, max_response_bytes=max_response_bytes)
        response["url"] = response.get("url") or current_url
        location = header_value(response, "location")
        redirect_entry = {
            "url": safe_url(current_url),
            "status": response["status"],
        }

        if is_redirect(response["status"]) and location:
            next_url = join_url(current_url, location)
            if not next_url:
                raise UrlAuditError("Redirecionamento contém uma URL inválida.")
            redirect_entry["location"] = safe_url(next_url)
            redirect_chain.append(redirect_entry)
            current_url = next_url
            continue

        redirect_chain.append(redirect_entry)
        return redirect_chain, response

    raise UrlAuditError(f"Limite de {max_redirects} redirecionamentos excedido.")


def fetch_public_resource(url, *, timeout, max_response_bytes, allow_private_network=False, connection_factory=None):
    parsed = parse_url(url)
    if not parsed:
        raise UrlAuditError("URL Audit aceita apenas URLs HTTP(S) com host válido.")

    addresses = resolve_host_addresses(parsed)
    if not allow_private_network:
        ensure_public_addresses(addresses)
    peer_ip = sorted(addresses)[0]
    connection_factory = connection_factory or pinned_connection_for_url
    connection = connection_factory(parsed, peer_ip, timeout)
    request_target = parsed.path or "/"
    if parsed.params:
        request_target += f";{parsed.params}"
    if parsed.query:
        request_target += f"?{parsed.query}"

    try:
        connection.request(
            "GET",
            request_target,
            headers={
                "Host": host_header(parsed),
                "User-Agent": URL_AUDIT_USER_AGENT,
                "Accept": "text/html,application/javascript,text/css,*/*;q=0.1",
            },
        )
        response = connection.getresponse()
    except (OSError, http.client.HTTPException, ssl.SSLError) as error:
        raise UrlAuditError(f"Falha de rede: {error}") from error

    try:
        headers = {key.lower(): value for key, value in response.getheaders()}
        set_cookies = [value for key, value in response.getheaders() if key.lower() == "set-cookie"]
        content_length = headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > max_response_bytes:
                    raise UrlAuditError("Resposta excede o limite de tamanho configurado.")
            except ValueError:
                pass

        body = response.read(max_response_bytes + 1)
        if len(body) > max_response_bytes:
            raise UrlAuditError("Resposta excede o limite de tamanho configurado.")

        return {
            "url": url,
            "status": response.status,
            "headers": headers,
            "set_cookies": set_cookies,
            "body": body,
        }
    finally:
        connection.close()


def analyze_response_headers(response):
    findings = []
    headers = response["headers"]
    url = response["url"]
    csp = headers.get("content-security-policy", "")
    html_response = is_html_response(response)

    parsed_url = parse_url(url)
    if parsed_url and parsed_url.scheme == "https" and "strict-transport-security" not in headers:
        findings.append(make_finding("Missing HSTS", url, 0, "strict-transport-security", "Resposta HTTPS sem Strict-Transport-Security.", "MEDIUM", "HTTPS response", "browser transport policy"))
    if html_response and not csp:
        findings.append(make_finding("Missing Content Security Policy", url, 0, "content-security-policy", "Resposta sem Content-Security-Policy.", "MEDIUM", "HTTP response", "browser script policy"))
    elif html_response and ("unsafe-inline" in csp or "unsafe-eval" in csp):
        findings.append(make_finding("Weak Content Security Policy", url, 0, "content-security-policy", "CSP permite unsafe-inline ou unsafe-eval.", "MEDIUM", "HTTP response", "browser script policy"))

    for cookie in response.get("set_cookies", []):
        cookie_name = response_cookie_name(cookie)
        if not is_sensitive_cookie_name(cookie_name):
            continue
        if "secure" not in cookie.lower() or "httponly" not in cookie.lower():
            findings.append(
                make_finding(
                    "Insecure Cookie",
                    url,
                    0,
                    "set-cookie",
                    f"Cookie sensivel '{cookie_name}' sem Secure ou HttpOnly (valor nao registrado).",
                    "MEDIUM",
                    "HTTP response",
                    "browser cookie storage",
                )
            )
            break
    return findings


def response_cookie_name(cookie_header):
    if not cookie_header:
        return ""
    name, _separator, _value = cookie_header.partition("=")
    return name.strip().lower()


def analyze_html_document(content, page_url):
    soup = BeautifulSoup(content, "html.parser")
    findings = []
    assets = []
    observations = []

    record_observation(observations, page_url, "page")

    for form in soup.find_all("form"):
        action_url = join_url(page_url, form.get("action") or page_url)
        if action_url:
            record_observation(observations, action_url, "form_action")
        sensitive_fields = sensitive_form_fields(form)
        if not sensitive_fields:
            continue
        method = (form.get("method") or "get").lower()
        if not action_url:
            continue
        line = getattr(form, "sourceline", 0) or 0
        field_summary = ", ".join(sorted(sensitive_fields))

        if method == "get":
            findings.append(make_finding("Sensitive Data in URL", page_url, line, "form", f"Formulário com campos sensíveis ({field_summary}) usa GET; valores podem aparecer na URL.", "HIGH", "form fields", "URL query string"))
        if parse_url(action_url).scheme != "https":
            findings.append(make_finding("Insecure Sensitive Data Transport", page_url, line, "form.action", f"Formulário com campos sensíveis envia para endpoint sem HTTPS ({safe_origin(action_url)}).", "HIGH", "form fields", "HTTP form submission"))
        if not same_origin(page_url, action_url):
            findings.append(make_finding("Sensitive Data to External Origin", page_url, line, "form.action", f"Formulário com campos sensíveis envia para origem externa ({safe_origin(action_url)}).", "MEDIUM", "form fields", "external form endpoint"))

    for script in soup.find_all("script"):
        source = script.get("src")
        if not source:
            inline_content = script.string or ""
            if inline_content.strip():
                findings.extend(analyze_javascript_asset(inline_content, f"{page_url}#inline-script", page_url))
                observations.extend(collect_javascript_observations(inline_content, f"{page_url}#inline-script", page_url))
            continue

        asset_url = join_url(page_url, source)
        if not asset_url:
            continue
        third_party = not same_origin(page_url, asset_url)
        record_observation(observations, asset_url, "script")
        if third_party and not script.get("integrity"):
            line = getattr(script, "sourceline", 0) or 0
            findings.append(make_finding("Third-Party Script Without Integrity", page_url, line, "script.src", f"Script externo sem Subresource Integrity: {safe_origin(asset_url)}.", "MEDIUM", "third-party script", "browser script loader"))
        assets.append({"url": asset_url, "kind": "javascript", "third_party": third_party})

    for anchor in soup.find_all("a"):
        href = anchor.get("href")
        if href:
            record_observation(observations, join_url(page_url, href), "anchor")

    for link in soup.find_all("link"):
        href = link.get("href")
        if not href:
            continue
        rel = " ".join(link.get("rel", [])).lower()
        record_observation(observations, join_url(page_url, href), "link")
        if "modulepreload" in rel or href.lower().split("?", 1)[0].endswith(".js"):
            asset_url = join_url(page_url, href)
            if not asset_url:
                continue
            assets.append({"url": asset_url, "kind": "javascript", "third_party": not same_origin(page_url, asset_url)})

    return findings, unique_assets(assets), unique_observations(observations)


def analyze_javascript_asset(content, asset_url, page_url):
    findings = []
    lines = content.splitlines() or [content]
    seen = set()
    ast_findings, ast_parsed = analyze_javascript_ast(content, asset_url, page_url)
    findings.extend(ast_findings)

    for line_number, line in enumerate(lines, start=1):
        lowered = line.lower()
        evidence = redact_sensitive_literals(line.strip())[:500]
        if not evidence:
            continue

        if SOURCE_MAP_PATTERN.search(line):
            add_unique_finding(findings, seen, make_finding("Exposed Source Map", asset_url, line_number, "sourceMappingURL", "Bundle JavaScript referencia source map publicamente acessível.", "MEDIUM", "public JavaScript asset", "source map reference"))

        if re.search(r"(?:localStorage|sessionStorage)\.setItem\s*\([^\n]*(token|password|session|jwt|auth)", line, re.IGNORECASE):
            add_unique_finding(findings, seen, make_finding("Insecure Client-Side Storage", asset_url, line_number, "browser storage", "Código armazena identificador sensível em localStorage ou sessionStorage.", "HIGH", "sensitive browser value", "client-side storage"))

        if not ast_parsed and "urlsearchparams" in lowered and SENSITIVE_FIELD_PATTERN.search(line):
            add_unique_finding(findings, seen, make_finding("Sensitive Data in URL", asset_url, line_number, "URLSearchParams", "Código monta query string com campo sensível; valor não foi registrado.", "HIGH", "sensitive browser value", "URL query string"))

        if not ast_parsed and SENSITIVE_FIELD_PATTERN.search(line):
            for endpoint in URL_LITERAL_PATTERN.findall(line):
                parsed_endpoint = parse_url(endpoint)
                if not parsed_endpoint:
                    continue
                if parsed_endpoint.scheme != "https":
                    add_unique_finding(findings, seen, make_finding("Insecure Sensitive Data Transport", asset_url, line_number, "request endpoint", f"Código combina dado sensível com endpoint sem HTTPS ({safe_origin(endpoint)}).", "HIGH", "sensitive browser value", "HTTP request"))
                elif not same_origin(page_url, endpoint):
                    add_unique_finding(findings, seen, make_finding("Sensitive Data to External Origin", asset_url, line_number, "request endpoint", f"Código combina dado sensível com origem externa ({safe_origin(endpoint)}).", "MEDIUM", "sensitive browser value", "external request"))

        if not ast_parsed and re.search(r"(?:window\.)?location(?:\.href)?\s*=\s*(?:location\.search|location\.hash|new URLSearchParams)", line, re.IGNORECASE):
            add_unique_finding(findings, seen, make_finding("Client-Side Open Redirect Risk", asset_url, line_number, "location", "Redirecionamento do navegador usa parâmetro de URL sem validação aparente.", "MEDIUM", "browser URL parameter", "window.location"))

    return findings


def analyze_javascript_ast(content, asset_url, page_url):
    tree = parse_javascript_ast(content)
    if not tree:
        return [], False

    findings = []
    seen = set()
    for node in walk_ast(tree):
        node_type = node.get("type")
        if node_type in {"CallExpression", "NewExpression"}:
            call_name = ast_callee_name(node.get("callee", {}))
            line = ast_line(node)

            if call_name == "URLSearchParams" and ast_contains_sensitive_data(node):
                add_unique_finding(
                    findings,
                    seen,
                    make_finding(
                        "Sensitive Data in URL",
                        asset_url,
                        line,
                        "URLSearchParams",
                        "Bundle monta query string com campo sensivel; valor nao foi registrado.",
                        "HIGH",
                        "sensitive browser value",
                        "URL query string",
                    ),
                )

            endpoint = ast_request_endpoint(node, call_name)
            if endpoint and ast_request_has_sensitive_data(node, call_name):
                resolved_endpoint = normalize_observed_url(page_url, endpoint) or endpoint
                parsed_endpoint = parse_url(resolved_endpoint)
                if parsed_endpoint and parsed_endpoint.scheme != "https":
                    add_unique_finding(
                        findings,
                        seen,
                        make_finding(
                            "Insecure Sensitive Data Transport",
                            asset_url,
                            line,
                            "request endpoint",
                            f"Bundle envia campo sensivel para endpoint sem HTTPS ({safe_origin(resolved_endpoint)}).",
                            "HIGH",
                            "sensitive browser value",
                            "HTTP request",
                        ),
                    )
                elif parsed_endpoint and not same_origin(page_url, resolved_endpoint):
                    add_unique_finding(
                        findings,
                        seen,
                        make_finding(
                            "Sensitive Data to External Origin",
                            asset_url,
                            line,
                            "request endpoint",
                            f"Bundle envia campo sensivel para origem externa ({safe_origin(resolved_endpoint)}).",
                            "MEDIUM",
                            "sensitive browser value",
                            "external request",
                        ),
                    )

            if call_name in {"location.assign", "location.replace", "window.location.assign", "window.location.replace"}:
                if any(ast_uses_url_input(argument) for argument in node.get("arguments", [])):
                    add_unique_finding(
                        findings,
                        seen,
                        make_finding(
                            "Client-Side Open Redirect Risk",
                            asset_url,
                            line,
                            "location",
                            "Redirecionamento client-side usa dado derivado da URL sem validacao aparente.",
                            "MEDIUM",
                            "browser URL parameter",
                            "window.location",
                        ),
                    )

        if node_type == "AssignmentExpression":
            if ast_location_target(node.get("left", {})) and ast_uses_url_input(node.get("right", {})):
                add_unique_finding(
                    findings,
                    seen,
                    make_finding(
                        "Client-Side Open Redirect Risk",
                        asset_url,
                        ast_line(node),
                        "location",
                        "Redirecionamento client-side usa dado derivado da URL sem validacao aparente.",
                        "MEDIUM",
                        "browser URL parameter",
                        "window.location",
                    ),
                )

    return findings, True


def parse_javascript_ast(content):
    if esprima is None:
        return None
    for parser in (esprima.parseScript, esprima.parseModule):
        try:
            return parser(content, {"loc": True, "tolerant": True}).toDict()
        except Exception:
            continue
    return None


def walk_ast(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from walk_ast(value)
    elif isinstance(node, list):
        for item in node:
            yield from walk_ast(item)


def ast_callee_name(node):
    if not isinstance(node, dict):
        return ""
    if node.get("type") == "Identifier":
        return str(node.get("name", ""))
    if node.get("type") == "MemberExpression":
        parent = ast_callee_name(node.get("object", {}))
        property_node = node.get("property", {})
        property_name = property_node.get("name") or property_node.get("value") or ""
        return f"{parent}.{property_name}" if parent else str(property_name)
    return ""


def ast_line(node):
    return int(node.get("loc", {}).get("start", {}).get("line", 0) or 0)


def ast_request_endpoint(node, call_name):
    arguments = node.get("arguments", [])
    if call_name == "fetch" or call_name == "axios" or call_name.startswith("axios."):
        return ast_literal_string(arguments[0]) if arguments else ""
    return ""


def ast_request_has_sensitive_data(node, call_name):
    arguments = node.get("arguments", [])
    if call_name == "fetch" or call_name == "axios" or call_name.startswith("axios."):
        return any(ast_contains_sensitive_data(argument) for argument in arguments[1:])
    return False


def ast_literal_string(node):
    if isinstance(node, dict) and node.get("type") == "Literal" and isinstance(node.get("value"), str):
        return node["value"]
    return ""


def ast_contains_sensitive_data(node):
    for child in walk_ast(node):
        if child.get("type") == "Identifier" and SENSITIVE_FIELD_PATTERN.search(str(child.get("name", ""))):
            return True
        if child.get("type") == "Literal" and isinstance(child.get("value"), str):
            if SENSITIVE_FIELD_PATTERN.search(child["value"]):
                return True
    return False


def ast_location_target(node):
    target_name = ast_callee_name(node)
    return target_name in {"location", "location.href", "window.location", "window.location.href"}


def ast_uses_url_input(node):
    for child in walk_ast(node):
        child_type = child.get("type")
        if child_type == "NewExpression" and ast_callee_name(child.get("callee", {})) == "URLSearchParams":
            return True
        if child_type == "MemberExpression":
            member_name = ast_callee_name(child)
            if member_name in {"location.search", "location.hash", "window.location.search", "window.location.hash"}:
                return True
    return False


def make_finding(vuln_type, asset_url, line, variable, evidence, confidence, source, sink):
    vuln = get_vulnerability(vuln_type)
    finding = Finding(
        vuln_type=vuln_type,
        category=vuln["category"],
        severity=vuln["severity"],
        file=asset_url,
        full_path=asset_url,
        line=line,
        function="URL Audit",
        variable=variable,
        description=vuln["description"],
        owasp=vuln["owasp"],
        cwe=vuln["cwe"],
        evidence=evidence,
        recommendation=vuln["recommendation"],
        confidence=confidence,
        rule_id=rule_id("URL", vuln_type),
        source=source,
        sink=sink,
        data_flow=simple_data_flow(source, sink, evidence),
        fix_suggestion=fix_suggestion_for(vuln_type, vuln["recommendation"]),
    )
    finding.validation_status, finding.confidence_reason = infer_validation(finding)
    return finding


def add_unique_finding(findings, seen, finding):
    key = (finding.vuln_type, finding.line, finding.evidence)
    if key not in seen:
        findings.append(finding)
        seen.add(key)


def sensitive_form_fields(form):
    fields = set()
    for field in form.find_all(["input", "textarea", "select"]):
        name = " ".join(filter(None, [field.get("name"), field.get("id"), field.get("type")]))
        match = SENSITIVE_FIELD_PATTERN.search(name)
        if match:
            fields.add(match.group(1).lower())
    return fields


def unique_assets(assets):
    unique = []
    seen = set()
    for asset in assets:
        key = asset["url"]
        if key not in seen:
            unique.append(asset)
            seen.add(key)
    return unique


def unique_observations(observations):
    unique = []
    seen = set()
    for observation in observations:
        key = (observation["url"], observation["source"])
        if key in seen:
            continue
        unique.append(observation)
        seen.add(key)
    return unique


def record_observation(observations, url, source):
    normalized_url = normalize_observed_url("", url)
    if not normalized_url:
        return
    observations.append({"url": normalized_url, "source": source})


def normalize_observed_url(base_url, value):
    if not value:
        return ""
    candidate = str(value).strip()
    if not candidate or candidate.startswith(("data:", "javascript:", "mailto:", "tel:", "#")):
        return ""
    joined = join_url(base_url or "", candidate)
    parsed = parse_url(joined)
    if not parsed or parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return ""
    return joined


def extract_source_map_url(line, asset_url):
    match = re.search(r"sourceMappingURL\s*=\s*([^\s*]+)", line, re.IGNORECASE)
    if not match:
        return ""
    return normalize_observed_url(asset_url, match.group(1).strip())


def collect_javascript_observations(content, asset_url, page_url):
    observations = []
    for line in content.splitlines() or [content]:
        if SOURCE_MAP_PATTERN.search(line):
            source_map_url = extract_source_map_url(line, asset_url)
            if source_map_url:
                record_observation(observations, source_map_url, "source_map")
        for endpoint in URL_LITERAL_PATTERN.findall(line):
            record_observation(observations, endpoint, "javascript_url")
    observations.extend(collect_ast_endpoint_observations(content, page_url))
    return unique_observations(observations)


def collect_header_observations(response, page_url):
    observations = []
    headers = response.get("headers", {})
    csp = headers.get("content-security-policy", "")
    if csp:
        for directive in csp.split(";"):
            parts = [part.strip(" '\"") for part in directive.strip().split() if part.strip()]
            for token in parts[1:]:
                if token.startswith("http://") or token.startswith("https://"):
                    record_observation(observations, token, "csp")
    for header_name in ("report-to", "nel"):
        raw_value = headers.get(header_name, "")
        for endpoint in URL_LITERAL_PATTERN.findall(raw_value):
            record_observation(observations, endpoint, header_name)
    for link_target in re.findall(r"<([^>]+)>", headers.get("link", "")):
        record_observation(observations, link_target, "link_header")
    return unique_observations(observations)


def collect_html_technology_markers(content):
    lowered = str(content or "").lower()
    markers = []
    marker_patterns = [
        ("Framework hint: Next.js", ("__next_data__", "/_next/", "id=\"__next\"", "id='__next'")),
        ("Framework hint: Nuxt", ("__nuxt__", "/_nuxt/")),
        ("Framework hint: Angular", ("ng-version", "ng-app", "angular.module", "zone.js")),
        ("Framework hint: Vue", ("data-v-", "__vue__", "vue.js", "vue.global")),
        ("Framework hint: SvelteKit", ("sveltekit", "/_app/immutable/", "__svelte")),
        ("Framework hint: Gatsby", ("___gatsby", "/page-data/")),
        ("Framework hint: Astro", ("astro-island", "data-astro-cid")),
        ("Framework hint: Remix", ("__remixcontext", "remix.init")),
        ("Build hint: Vite", ("/@vite/client", "__vite__", "vite/client")),
    ]
    for label, tokens in marker_patterns:
        if any(token in lowered for token in tokens):
            markers.append(label)

    generator_match = re.search(
        r"<meta[^>]+name=['\"]generator['\"][^>]+content=['\"]([^'\"]+)['\"]",
        content or "",
        re.IGNORECASE,
    )
    if generator_match:
        generator = generator_match.group(1).strip()
        markers.append(f"Generator: {generator[:80]}")
        generator_lower = generator.lower()
        if "wordpress" in generator_lower:
            markers.append("CMS hint: WordPress")
        if "drupal" in generator_lower:
            markers.append("CMS hint: Drupal")
        if "joomla" in generator_lower:
            markers.append("CMS hint: Joomla")

    if "wp-content" in lowered or "wp-includes" in lowered:
        markers.append("CMS hint: WordPress")
    if "drupal-settings-json" in lowered or "/sites/default/files/" in lowered:
        markers.append("CMS hint: Drupal")
    if "cdn.shopify.com" in lowered or "shopify.theme" in lowered:
        markers.append("Platform hint: Shopify")
    return deduplicate_strings(markers)


def collect_javascript_technology_markers(content, asset_url):
    lowered = str(content or "").lower()
    asset_lower = str(asset_url or "").lower()
    markers = []

    if any(token in lowered for token in ("webpackchunk", "__webpack_require__", "webpackjsonp")):
        markers.append("Build hint: Webpack")
    if any(token in lowered for token in ("/@vite/client", "import.meta.hot", "__vite__", "vite/client")):
        markers.append("Build hint: Vite")
    if any(token in lowered for token in ("react.createelement", "reactdom", "__reactfiber", "__reactdevtools")):
        markers.append("Library hint: React")
    if any(token in lowered for token in ("vue.createapp", "__vue__", "createapp(")):
        markers.append("Library hint: Vue")
    if any(token in lowered for token in ("angular.module", "platformbrowserdynamic", "zone.js")):
        markers.append("Framework hint: Angular")
    if any(token in lowered for token in ("__next_f", "__next_router__", "webpackchunk_n_e")):
        markers.append("Framework hint: Next.js")

    if "/_next/" in asset_lower:
        markers.append("Framework hint: Next.js")
    if "/_nuxt/" in asset_lower:
        markers.append("Framework hint: Nuxt")
    if "/_app/immutable/" in asset_lower:
        markers.append("Framework hint: SvelteKit")
    if "wp-content" in asset_lower or "wp-includes" in asset_lower:
        markers.append("CMS hint: WordPress")
    return deduplicate_strings(markers)


def collect_ast_endpoint_observations(content, page_url):
    tree = parse_javascript_ast(content)
    if not tree:
        return []
    observations = []
    for node in walk_ast(tree):
        if node.get("type") not in {"CallExpression", "NewExpression"}:
            continue
        call_name = ast_callee_name(node.get("callee", {}))
        endpoint = ast_request_endpoint(node, call_name)
        normalized_url = normalize_observed_url(page_url, endpoint)
        if normalized_url:
            observations.append({"url": normalized_url, "source": "javascript_endpoint"})
    return unique_observations(observations)


def fetch_json_resource(url, *, timeout, max_response_bytes):
    request = Request(
        url,
        headers={
            "User-Agent": URL_AUDIT_USER_AGENT,
            "Accept": "application/json",
        },
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            body = response.read(max_response_bytes + 1)
            if len(body) > max_response_bytes:
                raise UrlAuditError("Resposta JSON excede o limite configurado para enriquecimento.")
            headers = {key.lower(): value for key, value in response.getheaders()}
            return {
                "url": response.geturl(),
                "status": getattr(response, "status", response.getcode()),
                "headers": headers,
                "body": body,
            }
    except (URLError, OSError, ssl.SSLError, ValueError) as error:
        raise UrlAuditError(f"Falha na coleta de enriquecimento pÃºblico: {error}") from error


def discover_public_subdomains(final_url, *, timeout, limit, fetcher=None):
    parsed = parse_url(final_url)
    if not parsed or not parsed.hostname:
        return [], []

    family = site_family_key(parsed.hostname)
    if not family or "." not in family:
        return [], []

    query_url = f"https://crt.sh/?q={quote('%.' + family)}&output=json"
    fetcher = fetcher or fetch_json_resource
    try:
        response = fetcher(query_url, timeout=timeout, max_response_bytes=512 * 1024)
        payload = json.loads(response.get("body", b"[]").decode("utf-8", errors="replace"))
    except (UrlAuditError, json.JSONDecodeError, TypeError, ValueError):
        return [], []

    hostnames = []
    for entry in payload if isinstance(payload, list) else []:
        names = str(entry.get("name_value", "")).splitlines()
        for name in names:
            candidate = normalize_certificate_hostname(name)
            if candidate and candidate.endswith("." + family) and candidate != family:
                hostnames.append(candidate)

    ordered_hosts = sorted(set(hostnames))
    selected_hosts = ordered_hosts[:limit] if limit else ordered_hosts
    enrichment = [
        {
            "kind": "crt_sh",
            "url": query_url,
            "status": response.get("status", 0),
            "hosts_discovered": len(selected_hosts),
            "truncated": bool(limit and len(ordered_hosts) > limit),
        }
    ]
    return selected_hosts, enrichment


def normalize_certificate_hostname(value):
    candidate = str(value or "").strip().lower().lstrip("*.").rstrip(".")
    if not candidate or " " in candidate or "/" in candidate:
        return ""
    if not re.fullmatch(r"[a-z0-9.-]+", candidate):
        return ""
    return candidate


def discover_passive_surface_resources(base_url, *, timeout, max_response_bytes, fetcher, allow_private_network):
    resources = []
    observations = []
    for target in PASSIVE_DISCOVERY_TARGETS:
        resource_url = join_url(base_url, target["path"])
        if not resource_url:
            continue
        try:
            validate_url_scope(resource_url, allow_private_network=allow_private_network)
            response = fetcher(resource_url, timeout=timeout, max_response_bytes=max_response_bytes)
        except (UrlAuditError, OSError, URLError, HTTPError, ssl.SSLError, KeyError):
            continue

        if response["status"] >= 400:
            continue

        discovered = parse_passive_surface_resource(target["kind"], decode_body(response), response["url"])
        resources.append(
            {
                "kind": target["kind"],
                "url": safe_url(response["url"]),
                "status": response["status"],
                "routes_discovered": len(discovered),
            }
        )
        observations.extend(discovered)
    return resources, unique_observations(observations)


def parse_passive_surface_resource(kind, content, resource_url):
    observations = []
    if kind == "robots":
        for line in content.splitlines():
            clean_line = line.split("#", 1)[0].strip()
            if ":" not in clean_line:
                continue
            directive, value = clean_line.split(":", 1)
            directive = directive.strip().lower()
            value = value.strip()
            if directive in {"allow", "disallow", "sitemap"}:
                normalized_url = normalize_observed_url(resource_url, value)
                if normalized_url:
                    observations.append({"url": normalized_url, "source": f"robots_{directive}"})
    elif kind == "sitemap":
        for loc in re.findall(r"<loc>\s*([^<]+)\s*</loc>", content, flags=re.IGNORECASE):
            normalized_url = normalize_observed_url(resource_url, loc.strip())
            if normalized_url:
                observations.append({"url": normalized_url, "source": "sitemap"})
    elif kind == "manifest":
        try:
            payload = json.loads(content)
        except json.JSONDecodeError:
            payload = {}
        for key in ("start_url", "scope"):
            normalized_url = normalize_observed_url(resource_url, payload.get(key))
            if normalized_url:
                observations.append({"url": normalized_url, "source": f"manifest_{key}"})
        for icon in payload.get("icons", []):
            normalized_url = normalize_observed_url(resource_url, icon.get("src"))
            if normalized_url:
                observations.append({"url": normalized_url, "source": "manifest_icon"})
        for shortcut in payload.get("shortcuts", []):
            normalized_url = normalize_observed_url(resource_url, shortcut.get("url"))
            if normalized_url:
                observations.append({"url": normalized_url, "source": "manifest_shortcut"})
    elif kind == "securitytxt":
        for line in content.splitlines():
            clean_line = line.split("#", 1)[0].strip()
            if ":" not in clean_line:
                continue
            field_name, value = clean_line.split(":", 1)
            normalized_url = normalize_observed_url(resource_url, value.strip())
            if normalized_url:
                observations.append({"url": normalized_url, "source": f"securitytxt_{field_name.strip().lower()}"})
    return unique_observations(observations)


def build_surface_inventory(
    final_url,
    final_response,
    redirect_chain,
    assets,
    passive_resources,
    observations,
    findings,
    *,
    html_text="",
    technology_markers=None,
    public_subdomains=None,
    public_enrichment=None,
):
    page_url = safe_url(final_url)
    page_origin = safe_origin(final_url)
    page_host = (parse_url(final_url).hostname or "").lower()
    public_subdomains = sorted(set(public_subdomains or []))
    public_enrichment = list(public_enrichment or [])
    related_hosts = set(public_subdomains)
    external_origins = set()
    technologies = detect_technology_fingerprints(
        final_response,
        html_text=html_text,
        assets=assets,
        technology_markers=technology_markers,
    )
    route_index = {}

    for redirect in redirect_chain:
        record_surface_route(route_index, page_url, redirect.get("url"), "redirect")
        record_surface_route(route_index, page_url, redirect.get("location"), "redirect_target")

    record_surface_route(route_index, page_url, final_url, "page")

    for asset in assets:
        record_surface_route(route_index, page_url, asset.get("url"), f"asset_{asset.get('kind', 'resource')}")

    for observation in observations:
        record_surface_route(route_index, page_url, observation.get("url"), observation.get("source", "observed"))

    for resource in passive_resources:
        record_surface_route(route_index, page_url, resource.get("url"), f"passive_{resource.get('kind', 'resource')}")

    filtered_routes = []
    for route in route_index.values():
        host = (parse_url(route["url"]).hostname or "").lower()
        if host and same_site_family(host, page_host) and host != page_host:
            related_hosts.add(host)
        if route["same_origin"]:
            if route["category"] != "asset":
                filtered_routes.append(route)
        else:
            external_origins.add(route["origin"])

    filtered_routes = sorted(filtered_routes, key=lambda route: (route["category"], route["url"]))[:60]
    category_counts = Counter(route["category"] for route in filtered_routes)
    exposure_signals = build_surface_signals(
        category_counts,
        related_hosts,
        external_origins,
        passive_resources,
        findings,
        assets,
        public_subdomains,
        public_enrichment,
    )
    attack_surface_score = calculate_attack_surface_score(
        category_counts,
        related_hosts,
        external_origins,
        passive_resources,
        findings,
        assets,
        public_subdomains,
    )

    return {
        "primary_origin": page_origin,
        "page_host": page_host,
        "subdomains": sorted(related_hosts),
        "public_subdomains": public_subdomains,
        "external_origins": sorted(external_origins),
        "technology_fingerprints": technologies,
        "routes": [
            {
                "url": route["url"],
                "origin": route["origin"],
                "category": route["category"],
                "sources": sorted(route["sources"]),
            }
            for route in filtered_routes
        ],
        "passive_resources": passive_resources,
        "public_enrichment": public_enrichment,
        "exposure_signals": exposure_signals,
        "attack_surface_score": attack_surface_score,
        "attack_surface_posture": attack_surface_posture(attack_surface_score),
        "counts": {
            "related_hosts": len(related_hosts),
            "public_subdomains": len(public_subdomains),
            "external_origins": len(external_origins),
            "routes": len(filtered_routes),
            "login_surfaces": category_counts.get("auth", 0),
            "admin_surfaces": category_counts.get("admin", 0),
            "api_surfaces": category_counts.get("api", 0),
            "docs_surfaces": category_counts.get("docs", 0),
            "upload_surfaces": category_counts.get("files", 0),
            "source_maps": category_counts.get("source_map", 0),
            "passive_resources": len(passive_resources),
            "third_party_assets": sum(1 for asset in assets if asset.get("third_party")),
        },
    }


def record_surface_route(route_index, page_url, candidate_url, source):
    normalized_url = normalize_observed_url(page_url, candidate_url)
    if not normalized_url:
        return
    category = classify_surface_route(normalized_url, page_url)
    key = safe_url(normalized_url)
    if key not in route_index:
        route_index[key] = {
            "url": key,
            "origin": safe_origin(normalized_url),
            "same_origin": same_origin(page_url, normalized_url),
            "category": category,
            "sources": set(),
        }
    route_index[key]["sources"].add(source)


def classify_surface_route(candidate_url, page_url):
    parsed = parse_url(candidate_url)
    if not parsed:
        return "route"
    path = (parsed.path or "/").lower()
    if path.endswith((".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ico")):
        return "asset"
    if path.endswith(".map"):
        return "source_map"
    if any(token in path for token in ("/swagger", "/openapi", "/redoc", "/docs")):
        return "docs"
    if "/graphql" in path or path.startswith("/api/") or "/api/" in path or re.search(r"/v\d+/", path):
        return "api"
    if any(token in path for token in ("/admin", "/console", "/manage", "/backoffice")):
        return "admin"
    if any(token in path for token in ("/login", "/signin", "/signup", "/auth", "/oauth", "/sso", "/reset", "/password")):
        return "auth"
    if any(token in path for token in ("/upload", "/download", "/files", "/media", "/attachments")):
        return "files"
    if same_origin(page_url, candidate_url):
        return "route"
    return "external"


def build_surface_signals(category_counts, related_hosts, external_origins, passive_resources, findings, assets, public_subdomains, public_enrichment):
    finding_types = {finding.vuln_type for finding in findings}
    signals = []

    if category_counts.get("auth"):
        signals.append({"severity": "info", "title": "Fluxo de autenticação observado", "detail": "O frontend expõe páginas ou endpoints de autenticação acessíveis publicamente."})
    if category_counts.get("admin"):
        signals.append({"severity": "medium", "title": "Área administrativa aparente", "detail": "Foram observadas rotas com padrão de administração, console ou backoffice."})
    if category_counts.get("api"):
        signals.append({"severity": "medium", "title": "Superfície de API observada", "detail": "O frontend referencia endpoints de API ou GraphQL que merecem revisão de exposição e autenticação."})
    if category_counts.get("docs"):
        signals.append({"severity": "medium", "title": "Documentação técnica aparente", "detail": "Rotas com padrão de Swagger, OpenAPI, ReDoc ou docs foram observadas."})
    if related_hosts:
        signals.append({"severity": "info", "title": "Hosts relacionados observados", "detail": f"Foram observados {len(related_hosts)} hosts da mesma família expostos pelo frontend ou artefatos públicos."})
    if public_subdomains:
        signals.append({"severity": "info", "title": "Subdomínios públicos enriquecidos", "detail": f"A coleta passiva por fontes públicas retornou {len(public_subdomains)} hosts adicionais da mesma família."})
    if external_origins:
        signals.append({"severity": "info", "title": "Dependências externas visíveis", "detail": f"Foram observadas {len(external_origins)} origens externas referenciadas pelo fluxo público."})
    if passive_resources:
        signals.append({"severity": "info", "title": "Artefatos passivos públicos", "detail": "robots.txt, sitemap, manifest ou security.txt contribuíram para o inventário da superfície observada."})
    if public_enrichment:
        signals.append({"severity": "info", "title": "Fontes públicas consultadas", "detail": "CT logs públicos foram usados de forma passiva para complementar o inventário de ativos relacionados."})
    if any(asset.get("third_party") for asset in assets):
        signals.append({"severity": "info", "title": "Bundles de terceiros referenciados", "detail": "A página referencia ativos de terceiros que ampliam a superfície de supply chain no browser."})
    if "Exposed Source Map" in finding_types or category_counts.get("source_map"):
        signals.append({"severity": "medium", "title": "Source maps observados", "detail": "Source maps públicos podem revelar código-fonte, nomes internos e detalhes da aplicação."})
    if {"Missing Content Security Policy", "Weak Content Security Policy", "Missing HSTS"} & finding_types:
        signals.append({"severity": "medium", "title": "Headers defensivos frágeis", "detail": "O frontend depende de políticas de browser que estão ausentes ou frouxas."})
    return signals


def calculate_attack_surface_score(category_counts, related_hosts, external_origins, passive_resources, findings, assets, public_subdomains):
    finding_types = {finding.vuln_type for finding in findings}
    score = 0
    score += min(category_counts.get("auth", 0) * 4, 12)
    score += min(category_counts.get("admin", 0) * 10, 20)
    score += min(category_counts.get("api", 0) * 5, 18)
    score += min(category_counts.get("docs", 0) * 4, 12)
    score += min(category_counts.get("files", 0) * 4, 12)
    score += min(category_counts.get("source_map", 0) * 6, 12)
    score += min(len(related_hosts) * 5, 20)
    score += min(len(external_origins) * 2, 12)
    score += min(len(passive_resources) * 2, 8)
    score += min(sum(1 for asset in assets if asset.get("third_party")) * 2, 8)
    if "Missing Content Security Policy" in finding_types:
        score += 8
    if "Weak Content Security Policy" in finding_types:
        score += 6
    if "Missing HSTS" in finding_types:
        score += 8
    if "Sensitive Data in URL" in finding_types:
        score += 10
    if "Sensitive Data to External Origin" in finding_types:
        score += 8
    if "Insecure Sensitive Data Transport" in finding_types:
        score += 10
    if "Third-Party Script Without Integrity" in finding_types:
        score += 6
    return min(score, 100)


def attack_surface_posture(score):
    if score >= 70:
        return "Elevada"
    if score >= 40:
        return "Moderada"
    return "Reduzida"


def detect_technology_fingerprints(response, *, html_text="", assets=None, technology_markers=None):
    headers = response.get("headers", {})
    fingerprints = []
    assets = assets or []
    technology_markers = technology_markers or []
    server = headers.get("server")
    powered_by = headers.get("x-powered-by")
    via = headers.get("via")
    if server:
        fingerprints.append(f"Server: {server[:80]}")
        if "cloudflare" in server.lower():
            fingerprints.append("Edge: Cloudflare")
    if powered_by:
        fingerprints.append(f"X-Powered-By: {powered_by[:80]}")
    if via:
        fingerprints.append(f"Via: {via[:80]}")
    if headers.get("cf-ray"):
        fingerprints.append("Edge: Cloudflare")
    if headers.get("x-vercel-id"):
        fingerprints.append("Hosting: Vercel")
    if headers.get("x-amz-cf-id"):
        fingerprints.append("CDN: CloudFront")
    if headers.get("server-timing") and "cfcache" in headers.get("server-timing", "").lower():
        fingerprints.append("Edge: Cloudflare")

    fingerprints.extend(collect_html_technology_markers(html_text))
    fingerprints.extend(technology_markers)
    for asset in assets:
        asset_url = str(asset.get("url", ""))
        fingerprints.extend(collect_javascript_technology_markers("", asset_url))
    return deduplicate_strings(fingerprints)


def deduplicate_strings(values):
    unique = []
    seen = set()
    for value in values:
        if not value or value in seen:
            continue
        unique.append(value)
        seen.add(value)
    return unique


def same_site_family(hostname, reference_hostname):
    return hostname == reference_hostname or hostname.endswith("." + site_family_key(reference_hostname))


def site_family_key(hostname):
    parts = str(hostname or "").lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and len(parts[-2]) <= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def validate_url_scope(url, *, allow_private_network):
    parsed = parse_url(url)
    if not parsed or parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise UrlAuditError("URL Audit aceita apenas URLs HTTP(S) com host válido.")
    if allow_private_network:
        return set()

    addresses = resolve_host_addresses(parsed)
    ensure_public_addresses(addresses)
    return addresses


def resolve_host_addresses(parsed):
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(parsed.hostname, parsed.port or default_port(parsed))}
    except socket.gaierror as error:
        raise UrlAuditError(f"Não foi possível resolver o host: {parsed.hostname}") from error
    return addresses


def ensure_public_addresses(addresses):
    for address in addresses:
        ip_address = ipaddress.ip_address(address)
        if not ip_address.is_global:
            raise UrlAuditError("O URL Audit bloqueia redes privadas, loopback e endereços reservados por padrão.")


def pinned_connection_for_url(parsed, peer_ip, timeout):
    port = parsed.port or default_port(parsed)
    if parsed.scheme == "https":
        return PinnedHTTPSConnection(parsed.hostname, peer_ip, port, timeout)
    return PinnedHTTPConnection(parsed.hostname, peer_ip, port, timeout)


def default_port(parsed):
    return 443 if parsed.scheme == "https" else 80


def host_header(parsed):
    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    port = parsed.port
    if port and port != default_port(parsed):
        return f"{host}:{port}"
    return host


def safe_url(url):
    parsed = parse_url(url)
    if not parsed:
        return "<invalid URL>"
    query_names = [key for key, _value in parse_qsl(parsed.query, keep_blank_values=True)]
    query = "&".join(f"{key}=***" for key in query_names)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, query, ""))


def safe_origin(url):
    parsed = parse_url(url)
    if not parsed:
        return "<invalid origin>"
    return f"{parsed.scheme}://{parsed.netloc}"


def same_origin(first_url, second_url):
    first = parse_url(first_url)
    second = parse_url(second_url)
    if not first or not second:
        return False
    return (first.scheme, first.netloc.lower()) == (second.scheme, second.netloc.lower())


def parse_url(url):
    try:
        return urlparse(str(url))
    except (TypeError, ValueError):
        return None


def join_url(base_url, value):
    try:
        return urljoin(base_url, value)
    except (TypeError, ValueError):
        return None


def header_value(response, name):
    return response.get("headers", {}).get(name.lower(), "")


def is_redirect(status):
    return status in {301, 302, 303, 307, 308}


def is_html_response(response):
    content_type = header_value(response, "content-type").lower()
    return "text/html" in content_type or not content_type


def is_javascript_response(response):
    content_type = header_value(response, "content-type").lower()
    return "javascript" in content_type or response["url"].split("?", 1)[0].lower().endswith((".js", ".mjs"))


def decode_body(response):
    content_type = header_value(response, "content-type")
    charset_match = re.search(r"charset=([\w.-]+)", content_type, re.IGNORECASE)
    charset = charset_match.group(1) if charset_match else "utf-8"
    return response.get("body", b"").decode(charset, errors="replace")


def redact_sensitive_literals(text):
    return re.sub(
        r"((?:password|passwd|pwd|senha|token|access_token|refresh_token|authorization)\s*[:=]\s*['\"]?)[^'\"\s,;&}]+",
        r"\1***MASKED***",
        text,
        flags=re.IGNORECASE,
    )


def url_paths_for_result(final_url, assets):
    final_url_parts = parse_url(final_url)
    paths = [Path(final_url_parts.path or "index.html") if final_url_parts else Path("index.html")]
    for asset in assets:
        asset_parts = parse_url(asset["url"])
        paths.append(Path(asset_parts.path or "asset.js") if asset_parts else Path("asset.js"))
    return paths
