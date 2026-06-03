import re
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(PROJECT_ROOT))

from core.enrichment import fix_suggestion_for, frontend_source_for, infer_validation, rule_id, simple_data_flow
from core.finding import Finding
from core.vulnerability_db import get_vulnerability


SECRET_PATTERN = re.compile(r"(api[_-]?key|token|jwt|secret|password|bearer|private[_-]?key|aws_access_key_id)\s*[:=]", re.IGNORECASE)
STORAGE_SECRET_PATTERN = re.compile(
    r"(localStorage|sessionStorage)\.setItem\s*\(\s*['\"]([^'\"]*(token|jwt|session|password)[^'\"]*)['\"]",
    re.IGNORECASE,
)
LLM_OUTPUT_PATTERN = re.compile(r"(aiResponse|llmOutput|claudeResponse|gptResponse)", re.IGNORECASE)


def scan_js_file(file_path):
    file_path = Path(file_path)
    content = file_path.read_text(encoding="utf-8")
    lines = content.splitlines()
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

        if re.search(r"\beval\s*\(", line):
            add_finding(findings, seen, "Code Injection", file_path, line_number, "eval", stripped, "HIGH")

        if re.search(r"\bFunction\s*\(", line):
            add_finding(findings, seen, "Code Injection", file_path, line_number, "Function", stripped, "HIGH")

        if re.search(r"\b(setTimeout|setInterval)\s*\(\s*['\"]", line):
            add_finding(findings, seen, "Code Injection", file_path, line_number, "timer_string", stripped, "MEDIUM")

        storage_match = STORAGE_SECRET_PATTERN.search(line)
        if storage_match:
            add_finding(findings, seen, "Hardcoded Secret", file_path, line_number, storage_match.group(2), stripped, "HIGH")

        secret_match = SECRET_PATTERN.search(line)
        if secret_match:
            add_finding(findings, seen, "Hardcoded Secret", file_path, line_number, secret_match.group(1), stripped, "MEDIUM")

        if re.search(r"\b(fetch|axios)\s*\(\s*['\"]http://", line, re.IGNORECASE) or "XMLHttpRequest" in line and "http://" in line:
            add_finding(findings, seen, "Mixed Content", file_path, line_number, "http", stripped, "HIGH")

        if "postMessage(" in line or re.search(r"addEventListener\s*\(\s*['\"]message['\"]", line):
            if "event.origin" not in content and ".origin" not in line:
                add_finding(findings, seen, "Insecure postMessage", file_path, line_number, "postMessage", stripped, "LOW")

        if re.search(r"prompt\s*=.*\+.*user(Input|Prompt|Message|Text)", line, re.IGNORECASE):
            add_finding(findings, seen, "Prompt Injection Risk", file_path, line_number, "prompt", stripped, "MEDIUM")

        if LLM_OUTPUT_PATTERN.search(line) and re.search(r"(innerHTML|outerHTML|document.write|insertAdjacentHTML)", line):
            add_finding(findings, seen, "Insecure LLM Output Handling", file_path, line_number, "llm_output", stripped, "HIGH")

        if re.search(r"(toolName|functionCall).*(aiResponse|llmOutput|response)", line, re.IGNORECASE):
            add_finding(findings, seen, "Excessive Agency", file_path, line_number, "tool_call", stripped, "LOW")

    return findings


def add_finding(findings, seen, vuln_type, file_path, line, variable, evidence, confidence):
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
        line=line,
        function="JavaScript",
        variable=variable,
        description=vuln["description"],
        owasp=vuln["owasp"],
        cwe=vuln["cwe"],
        evidence=evidence,
        recommendation=vuln["recommendation"],
        confidence=confidence,
        rule_id=rule_id("JS", vuln_type),
        source=source,
        sink=sink,
        data_flow=simple_data_flow(source, sink, evidence),
        fix_suggestion=fix_suggestion_for(vuln_type, vuln["recommendation"]),
    )
    finding.validation_status, finding.confidence_reason = infer_validation(finding)
    findings.append(
        finding
    )


def is_comment_line(line):
    stripped = line.strip()
    return stripped.startswith("//") or stripped.startswith("/*") or stripped.endswith("*/")


def get_comment_lines(lines):
    comment_lines = set()
    in_block = False

    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()

        if in_block:
            comment_lines.add(line_number)
            if "*/" in stripped:
                in_block = False
            continue

        if stripped.startswith("/*"):
            comment_lines.add(line_number)
            in_block = "*/" not in stripped
            continue

        if stripped.startswith("//"):
            comment_lines.add(line_number)

    return comment_lines


def rule_id_for(vuln_type):
    return "JS-" + re.sub(r"[^A-Z0-9]+", "-", vuln_type.upper()).strip("-")


def scan_file(file_path, debug=False):
    return scan_js_file(file_path)
