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
    threat_model = metadata.get("threat_model", {})
    surfaces = threat_model.get("surfaces", [])
    findings_data = [finding.to_dict() for finding in findings]
    report_data = {
        "metadata": metadata,
        "findings": findings_data,
        "surfaces": surfaces,
    }
    report_json = json.dumps(report_data, ensure_ascii=False).replace("</", "<\\/")
    categories = sorted({finding.category for finding in findings})
    severities = [severity for severity in SEVERITY_ORDER if any(finding.severity == severity for finding in findings)]

    def option_tags(values):
        return "\n".join(f'<option value="{escape(str(value))}">{escape(str(value))}</option>' for value in values)

    def format_list(values, fallback):
        return escape(", ".join(values) or fallback)

    def severity_card(severity):
        count = metadata.get("findings_by_severity", {}).get(severity, 0)
        return (
            f'<div class="severity-pill severity-{severity.lower()}">'
            f"<span>{escape(severity)}</span><strong>{count}</strong>"
            "</div>"
        )

    severity_cards = "\n".join(severity_card(severity) for severity in SEVERITY_ORDER)
    category_options = option_tags(categories)
    severity_options = option_tags(severities)
    surface_cards = "\n".join(
        "<article>"
        f"<strong>{escape(surface.get('name', 'Superficie'))}</strong>"
        f"<span>{escape(surface.get('description', ''))}</span>"
        f"<small>{escape(', '.join(surface.get('risks', [])) or 'Sem riscos associados')}</small>"
        "</article>"
        for surface in surfaces
    ) or "<article><strong>Nenhuma superficie</strong><span>Nao foram detectadas superficies relevantes.</span><small>Sem riscos associados</small></article>"

    return f"""<!doctype html>
<html lang="pt-BR">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Hermes SAST Report</title>
    <style>
        :root {{
            color-scheme: light;
            --bg: #f4f7fb;
            --panel: #ffffff;
            --panel-soft: #eef4fb;
            --ink: #172033;
            --muted: #5c6b7d;
            --line: #d9e2ec;
            --brand: #176b87;
            --brand-dark: #0f4456;
            --critical: #8f1d1d;
            --high: #c2410c;
            --medium: #b7791f;
            --low: #16794c;
            --shadow: 0 18px 45px rgba(25, 43, 62, 0.12);
        }}

        * {{ box-sizing: border-box; }}

        body {{
            margin: 0;
            min-width: 320px;
            background:
                linear-gradient(145deg, rgba(23, 107, 135, 0.12), rgba(22, 121, 76, 0.08) 42%, transparent 72%),
                var(--bg);
            color: var(--ink);
            font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            line-height: 1.5;
        }}

        header {{
            padding: 34px clamp(18px, 5vw, 56px) 22px;
            background: linear-gradient(120deg, #102332, #176b87 58%, #25756a);
            color: #fff;
        }}

        header .eyebrow {{
            margin: 0 0 8px;
            color: rgba(255, 255, 255, 0.78);
            font-size: 12px;
            font-weight: 700;
            letter-spacing: 0;
            text-transform: uppercase;
        }}

        h1 {{
            margin: 0;
            font-size: clamp(30px, 5vw, 54px);
            line-height: 1.05;
            letter-spacing: 0;
        }}

        header p {{
            max-width: 760px;
            margin: 14px 0 0;
            color: rgba(255, 255, 255, 0.82);
            font-size: 16px;
        }}

        main {{
            width: min(1180px, calc(100% - 32px));
            margin: -24px auto 42px;
        }}

        section {{
            margin-top: 18px;
        }}

        h2 {{
            margin: 0 0 14px;
            font-size: 19px;
            letter-spacing: 0;
        }}

        .summary {{
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 12px;
        }}

        .metric, .panel {{
            border: 1px solid rgba(217, 226, 236, 0.9);
            border-radius: 8px;
            background: rgba(255, 255, 255, 0.96);
            box-shadow: var(--shadow);
        }}

        .metric {{
            min-height: 116px;
            padding: 18px;
        }}

        .metric span {{
            display: block;
            color: var(--muted);
            font-size: 12px;
            font-weight: 700;
            text-transform: uppercase;
        }}

        .metric strong {{
            display: block;
            margin-top: 8px;
            color: var(--ink);
            font-size: 32px;
            line-height: 1;
        }}

        .metric small {{
            display: block;
            margin-top: 9px;
            color: var(--muted);
        }}

        .panel {{
            padding: 18px;
        }}

        .executive-grid {{
            display: grid;
            grid-template-columns: minmax(0, 1.5fr) minmax(260px, 0.8fr);
            gap: 16px;
        }}

        .facts {{
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 10px;
        }}

        .fact {{
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 12px;
            background: var(--panel-soft);
        }}

        .fact span, .severity-pill span {{
            display: block;
            color: var(--muted);
            font-size: 12px;
            font-weight: 700;
            text-transform: uppercase;
        }}

        .fact strong {{
            display: block;
            margin-top: 4px;
            overflow-wrap: anywhere;
        }}

        .severity-stack {{
            display: grid;
            gap: 8px;
        }}

        .severity-pill {{
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            border-radius: 8px;
            padding: 10px 12px;
            border: 1px solid var(--line);
            background: #fff;
        }}

        .severity-pill strong {{ font-size: 20px; }}
        .severity-critical {{ border-left: 5px solid var(--critical); }}
        .severity-high {{ border-left: 5px solid var(--high); }}
        .severity-medium {{ border-left: 5px solid var(--medium); }}
        .severity-low {{ border-left: 5px solid var(--low); }}

        .toolbar {{
            display: grid;
            grid-template-columns: minmax(220px, 1fr) 190px 190px 138px;
            gap: 10px;
            margin-bottom: 14px;
        }}

        input, select, button {{
            width: 100%;
            min-height: 42px;
            border: 1px solid var(--line);
            border-radius: 8px;
            background: #fff;
            color: var(--ink);
            font: inherit;
        }}

        input, select {{
            padding: 0 12px;
        }}

        button {{
            cursor: pointer;
            background: var(--brand);
            color: #fff;
            border-color: var(--brand);
            font-weight: 700;
        }}

        button:hover {{ background: var(--brand-dark); }}

        .table-wrap {{
            overflow-x: auto;
            border: 1px solid var(--line);
            border-radius: 8px;
        }}

        table {{
            width: 100%;
            min-width: 920px;
            border-collapse: collapse;
            font-size: 13px;
            background: #fff;
        }}

        th, td {{
            padding: 12px;
            border-bottom: 1px solid var(--line);
            text-align: left;
            vertical-align: top;
        }}

        th {{
            position: sticky;
            top: 0;
            z-index: 1;
            background: #eef4fb;
            color: #27364a;
            font-size: 12px;
            text-transform: uppercase;
        }}

        tr:hover td {{ background: #f8fbfd; }}

        .badge {{
            display: inline-flex;
            align-items: center;
            min-height: 24px;
            padding: 3px 9px;
            border-radius: 999px;
            font-size: 12px;
            font-weight: 800;
            white-space: nowrap;
        }}

        .badge-critical {{ background: #fee2e2; color: var(--critical); }}
        .badge-high {{ background: #ffedd5; color: var(--high); }}
        .badge-medium {{ background: #fef3c7; color: var(--medium); }}
        .badge-low {{ background: #dcfce7; color: var(--low); }}
        .badge-neutral {{ background: #e8eef5; color: #304156; }}

        .detail-row td {{
            padding: 0;
            background: #fbfdff;
        }}

        .detail {{
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 12px;
            padding: 16px;
        }}

        .detail-box {{
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 12px;
            background: #fff;
        }}

        .detail-box strong {{
            display: block;
            margin-bottom: 6px;
            color: #26384d;
        }}

        code {{
            display: block;
            max-height: 140px;
            overflow: auto;
            white-space: pre-wrap;
            overflow-wrap: anywhere;
            border-radius: 8px;
            padding: 10px;
            background: #111827;
            color: #d1fae5;
            font-size: 12px;
        }}

        .surfaces {{
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 12px;
        }}

        .surfaces article {{
            border: 1px solid var(--line);
            border-radius: 8px;
            padding: 14px;
            background: #fff;
        }}

        .surfaces strong, .surfaces span, .surfaces small {{
            display: block;
        }}

        .surfaces span {{
            margin-top: 6px;
            color: var(--muted);
        }}

        .surfaces small {{
            margin-top: 10px;
            color: var(--brand-dark);
            overflow-wrap: anywhere;
        }}

        .empty {{
            padding: 26px;
            color: var(--muted);
            text-align: center;
        }}

        @media (max-width: 920px) {{
            .summary, .executive-grid, .toolbar, .surfaces {{
                grid-template-columns: 1fr 1fr;
            }}
        }}

        @media (max-width: 640px) {{
            main {{ width: min(100% - 20px, 1180px); }}
            .summary, .executive-grid, .facts, .toolbar, .surfaces, .detail {{
                grid-template-columns: 1fr;
            }}
            header {{ padding-inline: 18px; }}
        }}
    </style>
</head>
<body>
    <header>
        <p class="eyebrow">Hermes SAST</p>
        <h1>Relatorio de seguranca</h1>
        <p>Analise estatica defensiva para codigo autorizado, com priorizacao por severidade, contexto tecnico e filtros locais no proprio arquivo.</p>
    </header>

    <main>
        <section class="summary" aria-label="Metricas principais">
            <div class="metric"><span>Arquivos</span><strong>{metadata.get("total_files_scanned", 0)}</strong><small>Total analisado</small></div>
            <div class="metric"><span>Findings</span><strong id="visible-count">{len(findings)}</strong><small>Visiveis apos filtros</small></div>
            <div class="metric"><span>Risk score</span><strong>{metadata.get("risk_score", 0)}</strong><small>Pontuacao heuristica</small></div>
            <div class="metric"><span>Severidade maxima</span><strong>{escape(str(metadata.get("highest_severity", "NONE")))}</strong><small>Maior impacto encontrado</small></div>
        </section>

        <section class="executive-grid">
            <div class="panel">
                <h2>Resumo executivo</h2>
                <div class="facts">
                    <div class="fact"><span>Modo</span><strong>{escape(str(metadata.get("scan_mode", "quick")))}</strong></div>
                    <div class="fact"><span>Validados</span><strong>{metadata.get("validated_findings_count", 0)}</strong></div>
                    <div class="fact"><span>Categorias principais</span><strong>{format_list(metadata.get("top_categories", []), "Nenhuma")}</strong></div>
                    <div class="fact"><span>Tipos principais</span><strong>{format_list(metadata.get("top_vulnerability_types", []), "Nenhum")}</strong></div>
                </div>
            </div>
            <div class="panel">
                <h2>Distribuicao</h2>
                <div class="severity-stack">{severity_cards}</div>
            </div>
        </section>

        <section class="panel">
            <h2>Findings</h2>
            <div class="toolbar">
                <input id="search" type="search" placeholder="Buscar por arquivo, tipo, evidencia ou sugestao">
                <select id="severity-filter" aria-label="Filtrar por severidade">
                    <option value="">Todas severidades</option>
                    {severity_options}
                </select>
                <select id="category-filter" aria-label="Filtrar por categoria">
                    <option value="">Todas categorias</option>
                    {category_options}
                </select>
                <button id="reset-filters" type="button">Limpar filtros</button>
            </div>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Severidade</th>
                            <th>Tipo</th>
                            <th>Categoria</th>
                            <th>Arquivo</th>
                            <th>Linha</th>
                            <th>Validacao</th>
                            <th>CVSS</th>
                            <th>Detalhes</th>
                        </tr>
                    </thead>
                    <tbody id="findings-body"></tbody>
                </table>
            </div>
            <div id="empty-state" class="empty" hidden>Nenhum risco encontrado para os filtros atuais.</div>
        </section>

        <section class="panel">
            <h2>Modelo de ameacas</h2>
            <div class="surfaces">{surface_cards}</div>
        </section>
    </main>

    <script id="report-data" type="application/json">{report_json}</script>
    <script>
        const report = JSON.parse(document.getElementById("report-data").textContent);
        const findings = report.findings || [];
        const body = document.getElementById("findings-body");
        const emptyState = document.getElementById("empty-state");
        const visibleCount = document.getElementById("visible-count");
        const searchInput = document.getElementById("search");
        const severityFilter = document.getElementById("severity-filter");
        const categoryFilter = document.getElementById("category-filter");
        const resetButton = document.getElementById("reset-filters");

        function text(value) {{
            return value === null || value === undefined || value === "" ? "N/A" : String(value);
        }}

        function escapeHtml(value) {{
            return text(value)
                .replaceAll("&", "&amp;")
                .replaceAll("<", "&lt;")
                .replaceAll(">", "&gt;")
                .replaceAll('"', "&quot;")
                .replaceAll("'", "&#039;");
        }}

        function badgeClass(severity) {{
            const normalized = text(severity).toLowerCase();
            return ["critical", "high", "medium", "low"].includes(normalized) ? `badge-${{normalized}}` : "badge-neutral";
        }}

        function matchesFilters(finding) {{
            const query = searchInput.value.trim().toLowerCase();
            const severity = severityFilter.value;
            const category = categoryFilter.value;
            const haystack = [
                finding.type,
                finding.category,
                finding.severity,
                finding.file,
                finding.full_path,
                finding.evidence,
                finding.fix_suggestion,
                finding.recommendation,
                finding.owasp,
                finding.cwe
            ].map(text).join(" ").toLowerCase();

            return (!query || haystack.includes(query))
                && (!severity || finding.severity === severity)
                && (!category || finding.category === category);
        }}

        function renderDetail(finding) {{
            const suggestion = finding.fix_suggestion || finding.recommendation || "Sem sugestao registrada.";
            const dataFlow = Array.isArray(finding.data_flow) && finding.data_flow.length
                ? finding.data_flow.map(step => `${{text(step.stage)}}: ${{text(step.detail || step.value || step.name)}}`).join("\\n")
                : "Fluxo de dados nao informado.";

            return `
                <tr class="detail-row" hidden>
                    <td colspan="8">
                        <div class="detail">
                            <div class="detail-box"><strong>Evidencia</strong><code>${{escapeHtml(finding.evidence)}}</code></div>
                            <div class="detail-box"><strong>Sugestao</strong><p>${{escapeHtml(suggestion)}}</p></div>
                            <div class="detail-box"><strong>Mapeamento</strong><p>OWASP: ${{escapeHtml(finding.owasp)}}<br>CWE: ${{escapeHtml(finding.cwe)}}<br>Regra: ${{escapeHtml(finding.rule_id)}}</p></div>
                            <div class="detail-box"><strong>Fluxo de dados</strong><code>${{escapeHtml(dataFlow)}}</code></div>
                        </div>
                    </td>
                </tr>
            `;
        }}

        function renderRows() {{
            const visible = findings.filter(matchesFilters);
            visibleCount.textContent = visible.length;
            emptyState.hidden = visible.length !== 0;

            if (!visible.length) {{
                body.innerHTML = "";
                return;
            }}

            body.innerHTML = visible.map((finding, index) => `
                <tr>
                    <td><span class="badge ${{badgeClass(finding.severity)}}">${{escapeHtml(finding.severity)}}</span></td>
                    <td>${{escapeHtml(finding.type)}}</td>
                    <td>${{escapeHtml(finding.category)}}</td>
                    <td>${{escapeHtml(finding.file)}}</td>
                    <td>${{escapeHtml(finding.line)}}</td>
                    <td>${{escapeHtml(finding.validation_status)}}</td>
                    <td>${{escapeHtml(finding.cvss_score)}} ${{escapeHtml(finding.cvss_severity)}}</td>
                    <td><button type="button" class="detail-toggle" data-index="${{index}}">Abrir</button></td>
                </tr>
                ${{renderDetail(finding)}}
            `).join("");

            body.querySelectorAll(".detail-toggle").forEach((button) => {{
                button.addEventListener("click", () => {{
                    const detailRow = button.closest("tr").nextElementSibling;
                    const isHidden = detailRow.hidden;
                    detailRow.hidden = !isHidden;
                    button.textContent = isHidden ? "Fechar" : "Abrir";
                }});
            }});
        }}

        [searchInput, severityFilter, categoryFilter].forEach((control) => {{
            control.addEventListener("input", renderRows);
        }});

        resetButton.addEventListener("click", () => {{
            searchInput.value = "";
            severityFilter.value = "";
            categoryFilter.value = "";
            renderRows();
        }});

        renderRows();
    </script>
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
