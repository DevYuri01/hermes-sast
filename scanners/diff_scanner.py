import re
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(PROJECT_ROOT))

from core.enrichment import (
    fix_suggestion_for,
    frontend_source_for,
    infer_validation,
    mask_secret_evidence,
    rule_id,
    should_suppress_finding,
    simple_data_flow,
)
from core.finding import Finding
from core.vulnerability_db import get_vulnerability


SECRET_PATTERN = re.compile(r"(api[_-]?key|token|jwt|secret|password|bearer|private[_-]?key)\s*[:=]", re.IGNORECASE)


def scan_diff_file(diff_path):
    diff_path = Path(diff_path)
    lines = diff_path.read_text(encoding="utf-8").splitlines()
    findings = []
    changed_files = []
    current_file = diff_path.name
    added_line = 0

    for raw_line in lines:
        if raw_line.startswith("+++ b/"):
            current_file = raw_line.replace("+++ b/", "", 1).strip()
            if current_file not in changed_files:
                changed_files.append(current_file)
            added_line = 0
            continue

        if raw_line.startswith("@@"):
            match = re.search(r"\+(\d+)", raw_line)
            added_line = int(match.group(1)) - 1 if match else added_line
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            added_line += 1
            evidence = raw_line[1:].strip()
            detect_added_line(findings, current_file, added_line, evidence)
        elif not raw_line.startswith("-"):
            added_line += 1

    return findings, changed_files


def detect_added_line(findings, current_file, line, evidence):
    if not evidence or evidence.startswith("#") or evidence.startswith("//"):
        return

    lowered = evidence.lower()
    if re.search(r"\bos\.system\s*\(|\bsubprocess\.(run|popen)\s*\(", evidence):
        add_finding(findings, "Command Injection", current_file, line, "command", evidence, "HIGH", "diff added data", "command execution")
    if re.search(r"\b(eval|exec)\s*\(", evidence):
        add_finding(findings, "Code Injection", current_file, line, "eval", evidence, "HIGH", "diff added data", "dynamic code execution")
    if any(token in evidence for token in ["innerHTML", "document.write", "insertAdjacentHTML", "outerHTML"]):
        add_finding(findings, "DOM XSS", current_file, line, "dom_sink", evidence, "HIGH", frontend_source_for(evidence), "DOM rendering")
    if "fetch(" in lowered and "http://" in lowered:
        add_finding(findings, "Mixed Content", current_file, line, "http", evidence, "MEDIUM", "diff added URL", "browser HTTP request")
    if SECRET_PATTERN.search(evidence):
        add_finding(
            findings,
            "Hardcoded Secret",
            current_file,
            line,
            "secret",
            mask_secret_evidence(evidence),
            "HIGH",
            "diff added secret",
            "repository secret exposure",
        )


def add_finding(findings, vuln_type, file_path, line, variable, evidence, confidence, source, sink):
    if should_suppress_finding(vuln_type, evidence, file_path):
        return
    vuln = get_vulnerability(vuln_type)
    finding = Finding(
        vuln_type=vuln_type,
        category=vuln["category"],
        severity=vuln["severity"],
        file=file_path,
        full_path=str(file_path),
        line=line,
        function="Diff",
        variable=variable,
        description=vuln["description"],
        owasp=vuln["owasp"],
        cwe=vuln["cwe"],
        evidence=evidence,
        recommendation=vuln["recommendation"],
        confidence=confidence,
        rule_id=rule_id("DIFF", vuln_type),
        source=source,
        sink=sink,
        data_flow=simple_data_flow(source, sink, evidence),
        fix_suggestion=fix_suggestion_for(vuln_type, vuln["recommendation"]),
        introduced_in_diff=True,
    )
    finding.validation_status, finding.confidence_reason = infer_validation(finding)
    findings.append(finding)
