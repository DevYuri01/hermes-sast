import re
import sys
from pathlib import Path

from bs4 import BeautifulSoup

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(PROJECT_ROOT))

from core.enrichment import fix_suggestion_for, frontend_source_for, infer_validation, rule_id, simple_data_flow
from core.finding import Finding
from core.vulnerability_db import get_vulnerability


SECRET_PATTERN = re.compile(r"(api[_-]?key|token|secret|password|jwt|bearer|private[_-]?key|aws_access_key_id)\s*[:=]", re.IGNORECASE)
INLINE_EVENT_PATTERN = re.compile(r"\s(onclick|onerror|onload|onsubmit|onmouseover)\s*=", re.IGNORECASE)
LLM_OUTPUT_PATTERN = re.compile(r"(llmOutput|aiResponse|claudeResponse|gptResponse)", re.IGNORECASE)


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
                add_finding(findings, seen, vuln_type, file_path, line_number, pattern, stripped, "HIGH")

        if INLINE_EVENT_PATTERN.search(line):
            add_finding(findings, seen, "DOM XSS", file_path, line_number, "inline_event", stripped, "MEDIUM")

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

        if re.search(r"(src|href|action)\s*=\s*['\"]http://", line, re.IGNORECASE) or "fetch(\"http://" in line or "fetch('http://" in line:
            add_finding(findings, seen, "Mixed Content", file_path, line_number, "http", stripped, "HIGH")

        if "postMessage(" in line or re.search(r"addEventListener\s*\(\s*['\"]message['\"]", line):
            if "event.origin" not in content and ".origin" not in line:
                add_finding(findings, seen, "Insecure postMessage", file_path, line_number, "postMessage", stripped, "LOW")

        if LLM_OUTPUT_PATTERN.search(line) and re.search(r"(innerHTML|document.write|insertAdjacentHTML|outerHTML)", line):
            add_finding(findings, seen, "Insecure LLM Output Handling", file_path, line_number, "llm_output", stripped, "HIGH")

    for script in soup.find_all("script"):
        if script.string and has_non_comment_code(script.string):
            line_number = getattr(script, "sourceline", None) or find_tag_line(lines, "<script")
            if line_number not in comment_lines:
                add_finding(findings, seen, "DOM XSS", file_path, line_number, "inline_script", "<script> inline code", "LOW")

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

        if method == "post" and not has_csrf_token(form):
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

    for tag_name, attr in [("a", "href"), ("script", "src"), ("img", "src")]:
        for tag in soup.find_all(tag_name):
            value = tag.get(attr, "")
            if isinstance(value, str) and value.lower().startswith("http://"):
                line_number = getattr(tag, "sourceline", None) or find_tag_line(lines, f"<{tag_name}")
                add_finding(findings, seen, "Mixed Content", file_path, line_number, attr, f"{tag_name}.{attr}={value}", "HIGH")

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


def add_finding(findings, seen, vuln_type, file_path, line, variable, evidence, confidence):
    evidence = evidence.strip()
    if not evidence or is_comment_line(evidence):
        return

    key = (vuln_type, line, evidence)
    if key in seen:
        return

    seen.add(key)
    vuln = get_vulnerability(vuln_type)
    source = frontend_source_for(evidence)
    sink = variable or vuln_type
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
        data_flow=simple_data_flow(source, sink, evidence),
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


def has_non_comment_code(script_content):
    return any(not is_comment_line(line) for line in script_content.splitlines() if line.strip())


def find_tag_line(lines, tag_start):
    for line_number, line in enumerate(lines, start=1):
        if tag_start.lower() in line.lower():
            return line_number
    return 0


def rule_id_for(vuln_type):
    return "HTML-" + re.sub(r"[^A-Z0-9]+", "-", vuln_type.upper()).strip("-")


def scan_file(file_path, debug=False):
    return scan_html_file(file_path)
