import json
import re
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(PROJECT_ROOT))

from core.enrichment import (
    fix_suggestion_for,
    infer_validation,
    mask_secret_evidence,
    rule_id,
    should_suppress_finding,
    simple_data_flow,
)
from core.finding import Finding
from core.vulnerability_db import get_vulnerability


SECRET_KEY_PATTERN = re.compile(
    r"(api[_-]?key|token|jwt|secret|password|bearer|private[_-]?key|aws_access_key_id)\s*[:=]\s*.+",
    re.IGNORECASE,
)
SUSPICIOUS_PACKAGES = {"event-stream", "left-pad", "colors", "ua-parser-js"}


def scan_config_file(file_path):
    file_path = Path(file_path)
    name = file_path.name.lower()

    if name in {".env", ".env.example"}:
        return scan_env_file(file_path)
    if name == "requirements.txt":
        return scan_requirements_file(file_path)
    if name == "package.json":
        return scan_package_json(file_path)
    return []


def scan_env_file(file_path):
    findings = []
    for line_number, line in enumerate(read_lines(file_path), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if SECRET_KEY_PATTERN.search(stripped):
            add_finding(
                findings,
                "Hardcoded Secret",
                file_path,
                line_number,
                variable=stripped.split("=", 1)[0].split(":", 1)[0].strip(),
                evidence=mask_secret_evidence(stripped),
                confidence="HIGH",
                source="configuration file",
                sink="repository secret exposure",
            )
    return findings


def scan_requirements_file(file_path):
    findings = []
    for line_number, line in enumerate(read_lines(file_path), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        package_name = re.split(r"[<>=~!;\[]", stripped, maxsplit=1)[0].strip().lower()
        if package_name in SUSPICIOUS_PACKAGES:
            add_finding(findings, "Suspicious Dependency", file_path, line_number, package_name, stripped, "MEDIUM")
        if "==" not in stripped:
            add_finding(findings, "Dependency Without Pinned Version", file_path, line_number, package_name, stripped, "LOW")
    return findings


def scan_package_json(file_path):
    findings = []
    try:
        package_data = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return findings

    lines = read_lines(file_path)
    for section in ["dependencies", "devDependencies"]:
        dependencies = package_data.get(section, {})
        if not isinstance(dependencies, dict):
            continue
        for package_name, version in dependencies.items():
            line_number = find_line(lines, package_name)
            evidence = f"{section}.{package_name}: {version}"
            if package_name.lower() in SUSPICIOUS_PACKAGES:
                add_finding(findings, "Suspicious Dependency", file_path, line_number, package_name, evidence, "MEDIUM")
            if not is_pinned_version(str(version)):
                add_finding(findings, "Dependency Without Pinned Version", file_path, line_number, package_name, evidence, "LOW")
    return findings


def add_finding(findings, vuln_type, file_path, line, variable, evidence, confidence, source="dependency manifest", sink="supply chain"):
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
        function="Config",
        variable=variable,
        description=vuln["description"],
        owasp=vuln["owasp"],
        cwe=vuln["cwe"],
        evidence=evidence,
        recommendation=vuln["recommendation"],
        confidence=confidence,
        rule_id=rule_id("CFG", vuln_type),
        source=source,
        sink=sink,
        data_flow=simple_data_flow(source, sink, evidence),
        fix_suggestion=fix_suggestion_for(vuln_type, vuln["recommendation"]),
    )
    finding.validation_status, finding.confidence_reason = infer_validation(finding)
    findings.append(finding)


def read_lines(file_path):
    return file_path.read_text(encoding="utf-8").splitlines()


def find_line(lines, needle):
    for index, line in enumerate(lines, start=1):
        if needle in line:
            return index
    return 0


def is_pinned_version(version):
    return bool(re.match(r"^\d+(\.\d+){1,3}([A-Za-z0-9_.+-]*)?$", version))
