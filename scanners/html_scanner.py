import re
import sys
from pathlib import Path

from bs4 import BeautifulSoup

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(PROJECT_ROOT))

from core.enrichment import (
    FLOW_SENSITIVE_TYPES,
    calibrate_flow_confidence,
    extract_http_urls,
    fix_suggestion_for,
    frontend_source_for,
    has_postmessage_origin_validation,
    infer_validation,
    is_local_development_url,
    mask_secret_evidence,
    rule_id,
    has_sanitizer_hint,
    should_suppress_finding,
    simple_data_flow,
)
from core.finding import Finding
from core.vulnerability_db import get_vulnerability


SECRET_PATTERN = re.compile(r"(api[_-]?key|token|secret|password|jwt|bearer|private[_-]?key|aws_access_key_id)\s*[:=]", re.IGNORECASE)
INLINE_EVENT_PATTERN = re.compile(r"\s(onclick|onerror|onload|onsubmit|onmouseover)\s*=", re.IGNORECASE)
LLM_OUTPUT_PATTERN = re.compile(r"(llmOutput|aiResponse|claudeResponse|gptResponse)", re.IGNORECASE)
WEAK_CRYPTO_PATTERN = re.compile(r"(CryptoJS\.(MD5|SHA1)|createHash\s*\(\s*['\"](md5|sha1)['\"])", re.IGNORECASE)
SENSITIVE_RANDOM_PATTERN = re.compile(r"(token|secret|password|session|jwt|otp|code).*=.*Math\.random\s*\(", re.IGNORECASE)
STATE_CHANGING_FORM_HINTS = (
    "login",
    "signin",
    "signup",
    "register",
    "account",
    "profile",
    "admin",
    "password",
    "passwd",
    "reset",
    "delete",
    "update",
    "settings",
    "checkout",
    "payment",
    "token",
    "otp",
    "2fa",
    "mfa",
)


def scan_html_file(file_path):
    file_path = Path(file_path)
    content = file_path.read_text(encoding="utf-8")
    lines = content.splitlines()
    soup = BeautifulSoup(content, "html.parser")
    findings = []
    seen = set()
    comment_lines = get_comment_lines(lines)

    for line_number, line in enumerate(lines, start=1):
        if line_number in comment_lines or is_comment_line(line):
            continue

        stripped = line.strip()

        for pattern in ["innerHTML", "outerHTML", "document.write", "insertAdjacentHTML"]:
            if pattern in line:
                vuln_type = "Insecure LLM Output Handling" if LLM_OUTPUT_PATTERN.search(line) else "DOM XSS"
                add_finding(
                    findings,
                    seen,
                    vuln_type,
                    file_path,
                    line_number,
                    pattern,
                    stripped,
                    "HIGH",
                    sink=pattern,
                )

        if INLINE_EVENT_PATTERN.search(line):
            handler = extract_inline_event_handler(stripped)
            if handler_has_dom_flow(handler):
                sink = infer_inline_event_sink(handler)
                source = frontend_source_for(handler)
                add_finding(
                    findings,
                    seen,
                    "DOM XSS",
                    file_path,
                    line_number,
                    sink,
                    stripped,
                    "HIGH" if source != "untrusted frontend data" else "LOW",
                    source=source,
                    sink=sink,
                    data_flow=simple_data_flow(source, sink, stripped),
                )

        if WEAK_CRYPTO_PATTERN.search(line):
            add_finding(findings, seen, "Weak Cryptography", file_path, line_number, "weak_crypto", stripped, "HIGH")

        if SENSITIVE_RANDOM_PATTERN.search(line):
            add_finding(findings, seen, "Insecure Randomness", file_path, line_number, "Math.random", stripped, "MEDIUM")

        if "document.cookie" in line and "=" in line and has_insecure_cookie(line):
            add_finding(findings, seen, "Insecure Cookie", file_path, line_number, "document.cookie", stripped, "MEDIUM")

        if SECRET_PATTERN.search(line):
            add_finding(
                findings,
                seen,
                "Hardcoded Secret",
                file_path,
                line_number,
                SECRET_PATTERN.search(line).group(1),
                stripped,
                "MEDIUM",
            )

        if has_mixed_content_reference(line):
            add_finding(findings, seen, "Mixed Content", file_path, line_number, "http", stripped, "HIGH")

        if re.search(r"addEventListener\s*\(\s*['\"]message['\"]", line) or re.search(r"\bonmessage\s*=", line):
            if not has_postmessage_origin_validation(content):
                add_finding(findings, seen, "Insecure postMessage", file_path, line_number, "postMessage", stripped, "LOW")

        if LLM_OUTPUT_PATTERN.search(line) and re.search(r"(innerHTML|document.write|insertAdjacentHTML|outerHTML)", line):
            add_finding(findings, seen, "Insecure LLM Output Handling", file_path, line_number, "llm_output", stripped, "HIGH")

    for form in soup.find_all("form"):
        method = form.get("method", "").lower()
        line_number = getattr(form, "sourceline", None) or find_tag_line(lines, "<form")

        if method == "get" and form.find("input", attrs={"type": "password"}):
            add_finding(
                findings,
                seen,
                "Insecure Form",
                file_path,
                line_number,
                "password",
                'form method="GET" with password input',
                "HIGH",
            )

        if method == "post" and looks_like_state_changing_form(form) and not has_csrf_token(form):
            add_finding(
                findings,
                seen,
                "CSRF Risk",
                file_path,
                line_number,
                "form",
                "POST form without csrf hidden input",
                "MEDIUM",
            )

        action = form.get("action", "")
        if isinstance(action, str) and action.lower().startswith("http://"):
            add_finding(findings, seen, "Mixed Content", file_path, line_number, "action", f"form.action={action}", "HIGH")

    for tag_name, attr, confidence in [
        ("script", "src", "HIGH"),
        ("iframe", "src", "HIGH"),
        ("link", "href", "HIGH"),
        ("img", "src", "MEDIUM"),
        ("audio", "src", "LOW"),
        ("video", "src", "LOW"),
        ("source", "src", "LOW"),
    ]:
        for tag in soup.find_all(tag_name):
            value = tag.get(attr, "")
            if isinstance(value, str) and value.lower().startswith("http://") and not is_local_development_url(value):
                line_number = getattr(tag, "sourceline", None) or find_tag_line(lines, f"<{tag_name}")
                add_finding(findings, seen, "Mixed Content", file_path, line_number, attr, f"{tag_name}.{attr}={value}", confidence)

    for tag in soup.find_all("a"):
        target = tag.get("target", "").lower()
        rel = " ".join(tag.get("rel", [])).lower()
        if target == "_blank" and ("noopener" not in rel or "noreferrer" not in rel):
            line_number = getattr(tag, "sourceline", None) or find_tag_line(lines, "<a")
            add_finding(
                findings,
                seen,
                "Insecure Target Blank",
                file_path,
                line_number,
                "target",
                'target="_blank" without rel="noopener noreferrer"',
                "HIGH",
            )

    return findings


def add_finding(findings, seen, vuln_type, file_path, line, variable, evidence, confidence, source=None, sink="", data_flow=None):
    evidence = evidence.strip()
    if not evidence or is_comment_line(evidence):
        return
    if should_suppress_finding(vuln_type, evidence, file_path):
        return
    if vuln_type == "Hardcoded Secret":
        evidence = mask_secret_evidence(evidence)

    normalized_evidence = evidence
    if vuln_type == "Mixed Content":
        http_urls = extract_http_urls(evidence)
        if http_urls:
            normalized_evidence = http_urls[0]

    key = (vuln_type, line, normalized_evidence)
    if key in seen:
        return

    seen.add(key)
    vuln = get_vulnerability(vuln_type)
    source = frontend_source_for(evidence) if source is None else source
    sink = sink or variable or vuln_type
    data_flow = data_flow if data_flow is not None else simple_data_flow(source, sink, evidence)
    if vuln_type in FLOW_SENSITIVE_TYPES:
        confidence = calibrate_flow_confidence(confidence, source, sink, data_flow)
    finding = Finding(
        vuln_type=vuln_type,
        category=vuln["category"],
        severity=vuln["severity"],
        file=file_path,
        full_path=str(file_path),
        line=line or 0,
        function="HTML",
        variable=variable,
        description=vuln["description"],
        owasp=vuln["owasp"],
        cwe=vuln["cwe"],
        evidence=evidence,
        recommendation=vuln["recommendation"],
        confidence=confidence,
        rule_id=rule_id("HTML", vuln_type),
        source=source,
        sink=sink,
        data_flow=data_flow,
        fix_suggestion=fix_suggestion_for(vuln_type, vuln["recommendation"]),
    )
    finding.validation_status, finding.confidence_reason = infer_validation(finding)
    findings.append(
        finding
    )


def has_csrf_token(form):
    for input_tag in form.find_all("input", attrs={"type": "hidden"}):
        name = (input_tag.get("name") or "").lower()
        if name in {"csrf", "csrf_token", "_token"} or "csrf" in name:
            return True
    return False


def looks_like_state_changing_form(form):
    if form.find("input", attrs={"type": "password"}):
        return True

    context_parts = [
        form.get("action") or "",
        form.get("id") or "",
        form.get("name") or "",
        " ".join(form.get("class", [])),
    ]
    for field in form.find_all(["input", "button", "textarea", "select"]):
        context_parts.extend(
            [
                field.get("name") or "",
                field.get("id") or "",
                field.get("type") or "",
                field.get("value") or "",
            ]
        )
    context = " ".join(context_parts).lower()
    return any(hint in context for hint in STATE_CHANGING_FORM_HINTS)


def is_comment_line(line):
    stripped = line.strip()
    return (
        stripped.startswith("//")
        or stripped.startswith("/*")
        or stripped.endswith("*/")
        or stripped.startswith("<!--")
        or stripped.endswith("-->")
    )


def get_comment_lines(lines):
    comment_lines = set()
    in_js_block = False
    in_html_block = False

    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()

        if in_html_block:
            comment_lines.add(line_number)
            if "-->" in stripped:
                in_html_block = False
            continue

        if in_js_block:
            comment_lines.add(line_number)
            if "*/" in stripped:
                in_js_block = False
            continue

        if stripped.startswith("<!--"):
            comment_lines.add(line_number)
            in_html_block = "-->" not in stripped
            continue

        if stripped.startswith("/*"):
            comment_lines.add(line_number)
            in_js_block = "*/" not in stripped
            continue

        if stripped.startswith("//"):
            comment_lines.add(line_number)

    return comment_lines


def has_insecure_cookie(line):
    lowered = line.lower()
    return "secure" not in lowered or "samesite" not in lowered


def has_mixed_content_reference(line):
    lowered = (line or "").lower()
    http_urls = [url for url in extract_http_urls(line) if not is_local_development_url(url)]
    if not http_urls:
        return False

    if re.search(r"\b(src|action|formaction)\s*=\s*['\"]http://", line, re.IGNORECASE):
        return True
    if re.search(r"\b(fetch|axios)\s*\(\s*['\"]http://", line, re.IGNORECASE):
        return True
    if "xmlhttprequest" in lowered and "http://" in lowered:
        return True
    return False


def extract_inline_event_handler(line):
    match = re.search(r"\bon\w+\s*=\s*(['\"])(.*?)\1", line or "", flags=re.IGNORECASE)
    return match.group(2) if match else ""


def infer_inline_event_sink(handler):
    lowered = (handler or "").lower()
    for sink in ("innerhtml", "outerhtml", "insertadjacenthtml", "document.write", "eval(", "function("):
        if sink in lowered:
            return sink.replace("(", "")
    return "inline_event"


def handler_has_dom_flow(handler):
    lowered = (handler or "").lower()
    if not lowered or has_sanitizer_hint(lowered):
        return False

    risky_sinks = ("innerhtml", "outerhtml", "insertadjacenthtml", "document.write", "eval(", "function(")
    dynamic_sources = (
        "location.",
        "event.data",
        "urlsearchparams",
        "document.cookie",
        "localstorage",
        "sessionstorage",
        "userinput",
        "user_input",
        "inputvalue",
        "formdata",
        "form_data",
        "airesponse",
        "llmoutput",
        "clauderesponse",
        "gptresponse",
    )
    return any(token in lowered for token in risky_sinks) and any(token in lowered for token in dynamic_sources)


def has_non_comment_code(script_content):
    return any(not is_comment_line(line) for line in script_content.splitlines() if line.strip())


def has_risky_inline_script(script_content):
    if has_sanitizer_hint(script_content):
        return False

    risky_tokens = (
        "innerHTML",
        "outerHTML",
        "document.write",
        "insertAdjacentHTML",
        "eval(",
        "Function(",
        "location.search",
        "document.cookie",
        "localStorage",
        "sessionStorage",
        "postMessage(",
        "addEventListener('message'",
        'addEventListener("message"',
    )
    return has_non_comment_code(script_content) and any(token in script_content for token in risky_tokens)


def find_tag_line(lines, tag_start):
    for line_number, line in enumerate(lines, start=1):
        if tag_start.lower() in line.lower():
            return line_number
    return 0


def rule_id_for(vuln_type):
    return "HTML-" + re.sub(r"[^A-Z0-9]+", "-", vuln_type.upper()).strip("-")


def scan_file(file_path, debug=False):
    return scan_html_file(file_path)
