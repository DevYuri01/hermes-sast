import re
from pathlib import Path

from core.enrichment import fix_suggestion_for, infer_validation, rule_id
from core.finding import Finding
from core.vulnerability_db import get_vulnerability


# Curated static pairs only. Hermes never attempts authentication or network access.
DEFAULT_CREDENTIAL_PAIRS = {
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("administrator", "administrator"),
    ("root", "root"),
    ("test", "test"),
    ("guest", "guest"),
    ("user", "user"),
}
USERNAME_PATTERN = re.compile(
    r"\b(?P<key>username|user_name|login|usuario|admin_user)\b\s*[:=]\s*"
    r"(?P<quote>['\"]?)(?P<value>[A-Za-z0-9_.@-]{1,128})(?P=quote)",
    re.IGNORECASE,
)
PASSWORD_PATTERN = re.compile(
    r"\b(?P<key>password|passwd|pwd|senha|admin_pass)\b\s*[:=]\s*"
    r"(?P<quote>['\"]?)(?P<value>[A-Za-z0-9_.!@#$%&*+-]{1,128})(?P=quote)",
    re.IGNORECASE,
)
PAIR_WINDOW_LINES = 8


def scan_credential_file(file_path):
    file_path = Path(file_path)
    try:
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []

    usernames = extract_assignments(lines, USERNAME_PATTERN)
    passwords = extract_assignments(lines, PASSWORD_PATTERN)
    findings = []
    seen = set()

    for password_line, password_key, password_value in passwords:
        for username_line, username_key, username_value in usernames:
            if abs(password_line - username_line) > PAIR_WINDOW_LINES:
                continue
            if (username_value, password_value) not in DEFAULT_CREDENTIAL_PAIRS:
                continue

            finding = build_default_credentials_finding(
                file_path,
                password_line,
                username_key,
                password_key,
            )
            key = (finding.vuln_type, finding.line)
            if key not in seen:
                findings.append(finding)
                seen.add(key)
            break

    return findings


def extract_assignments(lines, pattern):
    assignments = []
    for line_number, line in enumerate(lines, start=1):
        if is_comment_line(line):
            continue
        for match in pattern.finditer(line):
            assignments.append(
                (
                    line_number,
                    match.group("key").lower(),
                    match.group("value").lower(),
                )
            )
    return assignments


def is_comment_line(line):
    return line.lstrip().startswith(("#", "//", "<!--", "*"))


def build_default_credentials_finding(file_path, line, username_key, password_key):
    vuln = get_vulnerability("Default Credentials")
    finding = Finding(
        vuln_type="Default Credentials",
        category=vuln["category"],
        severity=vuln["severity"],
        file=file_path,
        full_path=str(file_path),
        line=line,
        variable=f"{username_key}/{password_key}",
        description=vuln["description"],
        owasp=vuln["owasp"],
        cwe=vuln["cwe"],
        evidence="Par de credenciais padrão conhecido encontrado (valores mascarados).",
        recommendation=vuln["recommendation"],
        confidence="HIGH",
        rule_id=rule_id("CRED", "Default Credentials"),
        source="configuração estática de autenticação",
        sink="validação de login",
        fix_suggestion=fix_suggestion_for("Default Credentials", vuln["recommendation"]),
    )
    finding.validation_status, finding.confidence_reason = infer_validation(finding)
    return finding
