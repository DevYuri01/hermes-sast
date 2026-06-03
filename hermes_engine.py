import json
import importlib
from collections import Counter
from html import escape
from pathlib import Path

from core.enrichment import fix_suggestion_for, infer_validation
import scanners.config_scanner as config_scanner
import scanners.diff_scanner as diff_scanner
import scanners.html_scanner as html_scanner
import scanners.js_scanner as js_scanner
import scanners.python_scanner as python_scanner


PROJECT_ROOT = Path(__file__).resolve().parent
SUPPORTED_EXTENSIONS = {".py", ".html", ".htm", ".js", ".diff"}
SUPPORTED_CONFIG_FILES = {"requirements.txt", "package.json", ".env", ".env.example"}
IGNORED_DIRS = {"__pycache__", ".git", "node_modules", "venv", "env", ".venv", "dist", "build"}
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SEVERITY_SCORE = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 1}


def scan_file(file_path, scan_mode="quick"):
    file_path = Path(file_path)
    if file_path.suffix.lower() == ".diff":
        return scan_diff(file_path, scan_mode=scan_mode)

    findings = _scan_file_findings(file_path, scan_mode=scan_mode)
    return build_result(findings, [file_path], scan_mode=scan_mode)


def scan_directory(directory_path, scan_mode="quick"):
    directory_path = Path(directory_path)
    findings = []
    scanned_files = []

    for file_path in directory_path.rglob("*"):
        if should_ignore(file_path):
            continue

        if file_path.is_file() and is_supported_file(file_path):
            scanned_files.append(file_path)
            if file_path.suffix.lower() == ".diff":
                diff_findings, _changed_files = importlib.reload(diff_scanner).scan_diff_file(file_path)
                findings.extend(diff_findings)
            else:
                findings.extend(_scan_file_findings(file_path, scan_mode=scan_mode))

    return build_result(findings, scanned_files, scan_mode=scan_mode)


def scan_diff(diff_path, scan_mode="deep"):
    diff_path = Path(diff_path)
    findings, changed_files = importlib.reload(diff_scanner).scan_diff_file(diff_path)
    result = build_result(findings, [diff_path], scan_mode=scan_mode)
    result["metadata"]["changed_files"] = changed_files
    return result


def _scan_file_findings(file_path, scan_mode="quick"):
    suffix = file_path.suffix.lower()
    name = file_path.name.lower()

    if suffix == ".py":
        return importlib.reload(python_scanner).scan_python_file(file_path)

    if suffix in {".html", ".htm"}:
        return importlib.reload(html_scanner).scan_html_file(file_path)

    if suffix == ".js":
        return importlib.reload(js_scanner).scan_js_file(file_path)

    if name in SUPPORTED_CONFIG_FILES:
        return importlib.reload(config_scanner).scan_config_file(file_path)

    return []


def is_supported_file(file_path):
    return file_path.suffix.lower() in SUPPORTED_EXTENSIONS or file_path.name.lower() in SUPPORTED_CONFIG_FILES


def should_ignore(file_path):
    return any(part in IGNORED_DIRS for part in file_path.parts)


def build_result(findings, scanned_files, scan_mode="quick"):
    findings = deduplicate_findings(findings)
    enrich_findings(findings)
    category_counts = Counter(finding.category for finding in findings)
    severity_counts = Counter(finding.severity for finding in findings)
    type_counts = Counter(finding.vuln_type for finding in findings)

    metadata = {
        "total_files_scanned": len(scanned_files),
        "findings_by_file_type": dict(Counter(Path(finding.full_path).suffix.lower() for finding in findings)),
        "findings_by_category": dict(category_counts),
        "findings_by_severity": dict(severity_counts),
        "risk_score": calculate_risk_score(findings),
        "highest_severity": highest_severity(findings),
        "top_categories": [category for category, _count in category_counts.most_common(3)],
        "top_vulnerability_types": [vuln_type for vuln_type, _count in type_counts.most_common(5)],
        "threat_model": build_threat_model(findings, scanned_files),
        "scan_mode": scan_mode,
        "validated_findings_count": sum(1 for finding in findings if finding.validation_status == "likely_true_positive"),
        "introduced_findings_count": sum(1 for finding in findings if finding.introduced_in_diff),
    }

    return {
        "findings": findings,
        "metadata": metadata,
    }


def enrich_findings(findings):
    for finding in findings:
        if not getattr(finding, "fix_suggestion", ""):
            finding.fix_suggestion = fix_suggestion_for(finding.vuln_type, getattr(finding, "recommendation", ""))
        if not getattr(finding, "validation_status", "") or not getattr(finding, "confidence_reason", ""):
            finding.validation_status, finding.confidence_reason = infer_validation(finding)


def deduplicate_findings(findings):
    unique_findings = []
    seen = set()

    for finding in findings:
        key = (
            finding.vuln_type,
            finding.file,
            finding.line,
            finding.evidence,
        )
        if key in seen:
            continue

        seen.add(key)
        unique_findings.append(finding)

    return unique_findings


def calculate_risk_score(findings):
    return sum(SEVERITY_SCORE.get(finding.severity, 0) for finding in findings)


def highest_severity(findings):
    severities = {finding.severity for finding in findings}
    for severity in SEVERITY_ORDER:
        if severity in severities:
            return severity
    return "NONE"


def build_threat_model(findings, scanned_files):
    surfaces = {}
    sensitive_data = set()
    trust_boundaries = set()

    for file_path in scanned_files:
        suffix = Path(file_path).suffix.lower()
        name = Path(file_path).name.lower()
        if suffix == ".py":
            add_surface(surfaces, "Python backend", "Codigo Python analisado estaticamente.")
        elif suffix in {".html", ".htm"}:
            add_surface(surfaces, "Browser DOM", "Pagina HTML com formularios, scripts ou recursos externos.")
        elif suffix == ".js":
            add_surface(surfaces, "Frontend JavaScript", "Script client-side com manipulacao de DOM, storage ou chamadas HTTP.")
        elif suffix == ".diff":
            add_surface(surfaces, "Diff local", "Linhas adicionadas em alteracao local.")
        elif name in SUPPORTED_CONFIG_FILES:
            add_surface(surfaces, "Configuration", "Manifestos de dependencias ou arquivos de ambiente.")

    for finding in findings:
        map_finding_to_threat_model(finding, surfaces, sensitive_data, trust_boundaries)

    return {
        "surfaces": list(surfaces.values()),
        "sensitive_data": sorted(sensitive_data),
        "trust_boundaries": sorted(trust_boundaries),
        "probable_risks": [risk for risk, _count in Counter(f.vuln_type for f in findings).most_common(8)],
    }


def add_surface(surfaces, name, description):
    surfaces.setdefault(name, {"name": name, "description": description, "risks": []})


def add_surface_risk(surfaces, name, description, risk):
    add_surface(surfaces, name, description)
    if risk not in surfaces[name]["risks"]:
        surfaces[name]["risks"].append(risk)


def map_finding_to_threat_model(finding, surfaces, sensitive_data, trust_boundaries):
    vuln_type = finding.vuln_type
    category = finding.category

    if category == "API Security":
        add_surface_risk(surfaces, "Flask routes/API", "Rotas e endpoints backend expostos a requests.", vuln_type)
        trust_boundaries.add("backend request")
        sensitive_data.add("IDs de objetos")
    elif category == "Python Security":
        if vuln_type in {"Command Injection", "Code Injection"}:
            add_surface_risk(surfaces, "Command execution", "Chamadas que podem executar comando ou codigo dinamico.", vuln_type)
            trust_boundaries.add("user input")
        elif vuln_type == "SSRF":
            add_surface_risk(surfaces, "External HTTP", "Chamadas HTTP feitas pelo backend.", vuln_type)
            trust_boundaries.add("external HTTP")
        elif vuln_type == "Path Traversal":
            add_surface_risk(surfaces, "Filesystem", "Operacoes de leitura/escrita em arquivos.", vuln_type)
            trust_boundaries.add("filesystem")
        else:
            add_surface_risk(surfaces, "Python backend", "Codigo Python analisado estaticamente.", vuln_type)
    elif category == "Web Security":
        add_surface_risk(surfaces, "Browser DOM", "Entrada do navegador, formularios e renderizacao client-side.", vuln_type)
        trust_boundaries.add("browser DOM")
        if vuln_type in {"Insecure Form", "CSRF Risk"}:
            sensitive_data.add("passwords")
    elif category == "LLM Security":
        add_surface_risk(surfaces, "LLM input/output", "Prompts, respostas de modelo e uso de ferramentas.", vuln_type)
        trust_boundaries.add("LLM input/output")
        sensitive_data.add("prompts")
    elif category == "Secrets":
        add_surface_risk(surfaces, "Secrets", "Credenciais e tokens presentes em codigo ou configuracao.", vuln_type)
        sensitive_data.add("tokens/API keys")
    elif category == "Dependency Hygiene":
        add_surface_risk(surfaces, "Dependencies", "Manifestos locais de dependencias.", vuln_type)
        trust_boundaries.add("supply chain")


def save_report(result, report_path=None):
    if report_path is None:
        report_path = PROJECT_ROOT / "reports" / "hermes_report.json"

    report_path = Path(report_path)
    report_path.parent.mkdir(exist_ok=True)

    findings = result["findings"] if isinstance(result, dict) else result
    metadata = result.get("metadata", {}) if isinstance(result, dict) else {}
    report_data = {
        "metadata": metadata,
        "findings": [finding.to_dict() for finding in findings],
    }

    with open(report_path, "w", encoding="utf-8") as report_file:
        json.dump(report_data, report_file, indent=4, ensure_ascii=False)

    return report_path


def save_html_report(result, report_path=None):
    if report_path is None:
        report_path = PROJECT_ROOT / "reports" / "hermes_report.html"

    report_path = Path(report_path)
    report_path.parent.mkdir(exist_ok=True)

    findings = result["findings"] if isinstance(result, dict) else result
    metadata = result.get("metadata", {}) if isinstance(result, dict) else build_result(findings, [])["metadata"]
    html_report = render_html_report(findings, metadata)

    with open(report_path, "w", encoding="utf-8") as report_file:
        report_file.write(html_report)

    return report_path


def render_html_report(findings, metadata):
    rows = "\n".join(
        "<tr>"
        f"<td>{escape(finding.vuln_type)}</td>"
        f"<td>{escape(finding.category)}</td>"
        f"<td>{escape(finding.severity)}</td>"
        f"<td>{escape(finding.file)}</td>"
        f"<td>{finding.line}</td>"
        f"<td>{escape(finding.validation_status)}</td>"
        f"<td>{escape(finding.owasp)}</td>"
        f"<td>{escape(finding.evidence)}</td>"
        f"<td>{escape(finding.fix_suggestion or finding.recommendation)}</td>"
        "</tr>"
        for finding in findings
    )

    if not rows:
        rows = '<tr><td colspan="9">Nenhum risco encontrado.</td></tr>'

    threat_model = metadata.get("threat_model", {})
    surfaces = ", ".join(surface.get("name", "") for surface in threat_model.get("surfaces", [])) or "Nenhuma"

    return f"""<!doctype html>
<html lang="pt-BR">
<head>
    <meta charset="utf-8">
    <title>Hermes SAST Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 32px; color: #172033; }}
        h1, h2 {{ color: #111827; }}
        .summary {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }}
        .metric {{ border: 1px solid #d8dee9; border-radius: 8px; padding: 14px; background: #f8fafc; }}
        .metric strong {{ display: block; font-size: 22px; margin-top: 6px; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
        th, td {{ border: 1px solid #d8dee9; padding: 8px; text-align: left; vertical-align: top; }}
        th {{ background: #eef2f7; }}
    </style>
</head>
<body>
    <h1>Hermes SAST Report</h1>
    <p>Relatorio estatico defensivo para codigo autorizado. Findings sao heuristicos e devem ser revisados manualmente.</p>

    <div class="summary">
        <div class="metric">Arquivos<strong>{metadata.get("total_files_scanned", 0)}</strong></div>
        <div class="metric">Findings<strong>{len(findings)}</strong></div>
        <div class="metric">Risk Score<strong>{metadata.get("risk_score", 0)}</strong></div>
        <div class="metric">Severidade maxima<strong>{escape(str(metadata.get("highest_severity", "NONE")))}</strong></div>
    </div>

    <h2>Resumo Executivo</h2>
    <p><strong>Modo:</strong> {escape(str(metadata.get("scan_mode", "quick")))}</p>
    <p><strong>Categorias principais:</strong> {escape(", ".join(metadata.get("top_categories", [])) or "Nenhuma")}</p>
    <p><strong>Tipos principais:</strong> {escape(", ".join(metadata.get("top_vulnerability_types", [])) or "Nenhum")}</p>
    <p><strong>Superficies detectadas:</strong> {escape(surfaces)}</p>

    <h2>Findings</h2>
    <table>
        <thead>
            <tr>
                <th>Tipo</th>
                <th>Categoria</th>
                <th>Severidade</th>
                <th>Arquivo</th>
                <th>Linha</th>
                <th>Validacao</th>
                <th>OWASP</th>
                <th>Evidencia</th>
                <th>Sugestao</th>
            </tr>
        </thead>
        <tbody>{rows}</tbody>
    </table>
</body>
</html>
"""


if __name__ == "__main__":
    target = PROJECT_ROOT / "samples"
    scan_result = scan_directory(target, scan_mode="deep")
    saved_report = save_report(scan_result)
    saved_html_report = save_html_report(scan_result)

    for finding in scan_result["findings"]:
        print(finding.to_dict())

    print(f"\nMetadata: {scan_result['metadata']}")
    print(f"Relatorio salvo em: {saved_report}")
    print(f"Relatorio HTML salvo em: {saved_html_report}")
