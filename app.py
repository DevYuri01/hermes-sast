import json
import importlib
from pathlib import Path
from tempfile import NamedTemporaryFile

import pandas as pd
import plotly.express as px
import streamlit as st

import core.dependency_audit
import core.finding
import core.url_audit
import core.vulnerability_db
import hermes_engine


PROJECT_ROOT = Path(__file__).resolve().parent
LOGO_PATH = PROJECT_ROOT / "assets" / "hermes_logo.png"
ASCII_LOGO = r"""      ___           ___           ___           ___           ___           ___
     /\__\         /\  \         /\  \         /\__\         /\  \         /\  \
    /:/  /        /::\  \       /::\  \       /::|  |       /::\  \       /::\  \
   /:/__/        /:/\:\  \     /:/\:\  \     /:|:|  |      /:/\:\  \     /:/\ \  \
  /::\  \ ___   /::\~\:\  \   /::\~\:\  \   /:/|:|__|__   /::\~\:\  \   _\:\~\ \  \
 /:/\:\  /\__\ /:/\:\ \:\__\ /:/\:\ \:\__\ /:/ |::::\__\ /:/\:\ \:\__\ /\ \:\ \ \__\
 \/__\:\/:/  / \:\~\:\ \/__/ \/_|::\/:/  / \/__/~~/:/  / \:\~\:\ \/__/ \:\ \:\ \/__/
      \::/  /   \:\ \:\__\      |:|::/  /        /:/  /   \:\ \:\__\    \:\ \:\__\
      /:/  /     \:\ \/__/      |:|\/__/        /:/  /     \:\ \/__/     \:\/:/  /
     /:/  /       \:\__\        |:|  |         /:/  /       \:\__\        \::/  /
     \/__/         \/__/         \|__|         \/__/         \/__/         \/__/"""
SUPPORTED_TYPES = ["py", "html", "htm", "js", "diff", "json", "txt", "env"]
UPLOAD_TYPES = ["py", "html", "htm", "js"]
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SAMPLE_TARGETS = {
    "API vulnerável": PROJECT_ROOT / "samples" / "vulnerable_api.py",
    "Frontend AI": PROJECT_ROOT / "samples" / "vulnerable_frontend_ai.html",
    "LLM app": PROJECT_ROOT / "samples" / "vulnerable_llm_app.py",
    "Página HTML": PROJECT_ROOT / "samples" / "vulnerable_page.html",
    "Script JS": PROJECT_ROOT / "samples" / "vulnerable_script.js",
    "Data Flow Python": PROJECT_ROOT / "samples" / "data_flow_vulnerable.py",
    "Threat Model App": PROJECT_ROOT / "samples" / "threat_model_app.py",
    "Diff local": PROJECT_ROOT / "samples" / "sample.diff",
    "Dependências Python": PROJECT_ROOT / "samples" / "dependency_examples" / "requirements.txt",
    "Dependências JS": PROJECT_ROOT / "samples" / "dependency_examples" / "package.json",
    "Diretório samples": PROJECT_ROOT / "samples",
}


def count_severity(findings, severity):
    return sum(1 for finding in findings if finding.severity == severity)


def severity_label(severity):
    if severity in {"CRITICAL", "HIGH"}:
        return "Grave"
    if severity == "MEDIUM":
        return "Médio"
    return "Baixo"


def severity_color(severity):
    if severity in {"CRITICAL", "HIGH"}:
        return "vermelho"
    if severity == "MEDIUM":
        return "amarelo"
    return "verde"


def severity_badge(severity):
    return f"{severity_label(severity)} ({severity_color(severity)})"


def badge(text, kind="neutral"):
    colors = {
        "critical": ("#fee2e2", "#991b1b"),
        "high": ("#ffe5e5", "#8a1111"),
        "medium": ("#fff4cc", "#7a5a00"),
        "low": ("#e8f7ee", "#145c2e"),
        "category": ("#e0f2fe", "#075985"),
        "confidence": ("#ede9fe", "#5b21b6"),
        "neutral": ("#f1f5f9", "#334155"),
    }
    background, foreground = colors.get(kind, colors["neutral"])
    return (
        f"<span style='display:inline-block;padding:4px 9px;border-radius:999px;"
        f"background:{background};color:{foreground};font-size:12px;font-weight:700;"
        f"margin-right:6px;margin-bottom:6px'>{text}</span>"
    )


def severity_badge_html(severity):
    if severity == "CRITICAL":
        return badge("CRITICAL - Grave", "critical")
    if severity == "HIGH":
        return badge("HIGH - Grave", "high")
    if severity == "MEDIUM":
        return badge("MEDIUM - Médio", "medium")
    return badge("LOW - Baixo", "low")


def visual_risk_level(severity):
    if severity in {"CRITICAL", "HIGH"}:
        return "Grave"
    if severity == "MEDIUM":
        return "Médio"
    return "Baixo"


def severity_filter_values(visual_level):
    mapping = {
        "Grave": ["CRITICAL", "HIGH"],
        "Médio": ["MEDIUM"],
        "Baixo": ["LOW"],
    }
    return mapping.get(visual_level, [])


def style_severity(row):
    severity = row["severity"]
    if severity in {"CRITICAL", "HIGH"}:
        background = "#ffe5e5"
        text = "#8a1111"
    elif severity == "MEDIUM":
        background = "#fff4cc"
        text = "#7a5a00"
    else:
        background = "#e8f7ee"
        text = "#145c2e"
    return [f"background-color: {background}; color: {text};"] * len(row)


def highest_severity(findings):
    severities = {finding.severity for finding in findings}
    for severity in SEVERITY_ORDER:
        if severity in severities:
            return severity_badge(severity)
    return "Nenhuma"


def top_values(df, column, limit=3):
    if df.empty or column not in df:
        return "Nenhum"
    return ", ".join(df[column].value_counts().head(limit).index)


def value_counts_frame(df, column, order=None, limit=None):
    if df.empty or column not in df:
        return pd.DataFrame(columns=[column, "count"])

    counts = df[column].value_counts()
    if order:
        counts = counts.reindex(order).dropna()
    if limit:
        counts = counts.head(limit)
    return counts.rename_axis(column).reset_index(name="count")


def cvss_band(score):
    try:
        score = float(score)
    except (TypeError, ValueError):
        return "Unknown"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


def executive_recommendation(df):
    if df.empty:
        return "Nenhum achado foi identificado."
    categories = set(df["category"])
    if "LLM Security" in categories:
        return "Priorize validação de prompts, tratamento seguro da saída de LLM e restrição de ferramentas de agentes."
    if "API Security" in categories:
        return "Priorize autenticação, autorização por objeto e controle de dados recebidos pela API."
    if "Python Security" in categories:
        return "Priorize sinks críticos como execução de comandos, SQL dinâmico, SSRF e acesso a arquivos."
    return "Priorize os achados graves e revise configurações web antes de publicar a aplicação."


def highest_cvss_info(df):
    if df.empty or "cvss_score" not in df:
        return 0.0, "Nenhum"

    cvss_df = df.copy()
    cvss_df["cvss_score"] = pd.to_numeric(cvss_df["cvss_score"], errors="coerce").fillna(0.0)
    if cvss_df.empty:
        return 0.0, "Nenhum"

    top_row = cvss_df.sort_values("cvss_score", ascending=False).iloc[0]
    return float(top_row["cvss_score"]), top_row.get("type", "Nenhum")


def dataframe_to_json(df, metadata):
    return json.dumps(
        {"metadata": metadata, "findings": df.to_dict(orient="records")},
        indent=4,
        ensure_ascii=False,
    )


def owasp_coverage_frame(metadata):
    coverage = metadata.get("owasp_coverage", {})
    rows = coverage.get("rows", [])
    return pd.DataFrame(
        [
            {
                "Família": row.get("family", ""),
                "OWASP": row.get("owasp", ""),
                "Status": row.get("status", ""),
                "Achados": row.get("findings_count", 0),
                "Maior severidade": row.get("max_severity", "NONE"),
                "Regras Hermes": ", ".join(row.get("rules", [])),
                "Categorias": ", ".join(row.get("categories", [])),
                "CWEs": ", ".join(row.get("cwes", [])),
            }
            for row in rows
        ]
    )


def normalize_scan_result(result, selected_path):
    if isinstance(result, dict):
        return result

    return {
        "findings": result,
        "metadata": {
            "total_files_scanned": 1 if Path(selected_path).is_file() else 0,
            "findings_by_file_type": {},
            "findings_by_category": {},
            "findings_by_severity": {},
        },
    }


def detect_file_type(file_name):
    extension = Path(str(file_name)).suffix.lower()
    labels = {
        ".py": "Python",
        ".html": "HTML",
        ".htm": "HTML",
        ".js": "JavaScript",
    }
    return labels.get(extension, "Tipo não suportado")


def format_file_size(size_bytes):
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes / (1024 * 1024):.1f} MB"


def save_uploaded_file(uploaded_file):
    suffix = Path(uploaded_file.name).suffix
    with NamedTemporaryFile(delete=False, suffix=suffix) as temp_file:
        temp_file.write(uploaded_file.getvalue())
        return Path(temp_file.name)


def run_analysis(selected_path, display_target, scan_mode, uploaded_file=None):
    importlib.reload(core.finding)
    importlib.reload(core.vulnerability_db)
    engine = importlib.reload(hermes_engine)

    if selected_path.is_dir():
        result = engine.scan_directory(selected_path, scan_mode=scan_mode)
    elif selected_path.suffix.lower() == ".diff":
        result = engine.scan_diff(selected_path, scan_mode=scan_mode)
    else:
        result = engine.scan_file(selected_path, scan_mode=scan_mode)

    result = normalize_scan_result(result, selected_path)
    html_report_path = engine.save_html_report(result)

    findings = result["findings"]
    if uploaded_file is not None:
        for finding in findings:
            finding.file = uploaded_file.name

    st.session_state["scan_result"] = result
    st.session_state["scan_target"] = str(display_target)
    st.session_state["scan_mode"] = scan_mode
    st.session_state["html_report_path"] = str(html_report_path)
    st.session_state["analyzed_file"] = str(display_target)


def run_url_analysis(target_url, options):
    importlib.reload(core.finding)
    importlib.reload(core.vulnerability_db)
    engine = importlib.reload(hermes_engine)
    url_audit = importlib.reload(core.url_audit)
    result = url_audit.audit_url(
        target_url,
        options=options,
    )
    html_report_path = engine.save_html_report(result)

    st.session_state["scan_result"] = result
    st.session_state["scan_target"] = target_url
    st.session_state["scan_mode"] = "url_audit"
    st.session_state["html_report_path"] = str(html_report_path)
    st.session_state["analyzed_file"] = target_url


def run_dependency_audit(target_path, timeout):
    dependency_audit = importlib.reload(core.dependency_audit)
    audit = dependency_audit.audit_dependencies(target_path, timeout=timeout)
    st.session_state["dependency_audit_result"] = audit
    st.session_state["dependency_audit_target"] = str(target_path)
    st.session_state["dependency_audit_html"] = dependency_audit.render_dependency_audit_html(audit)


def dependency_advisory_frame(audit):
    rows = []
    for component in audit.get("components", []):
        for advisory in component.get("advisories", []):
            rows.append(
                {
                    "Dependência": component.get("name", ""),
                    "Ecossistema": component.get("ecosystem", ""),
                    "Versão": component.get("version", ""),
                    "Advisory": advisory.get("id", ""),
                    "Aliases": ", ".join(advisory.get("aliases", [])),
                    "Severidade": advisory.get("severity", "UNKNOWN"),
                    "Resumo": advisory.get("summary", ""),
                    "Referência": advisory.get("url", ""),
                }
            )
    return pd.DataFrame(rows)


def resolve_dashboard_path(value):
    target = Path(value).expanduser()
    if not target.is_absolute():
        target = PROJECT_ROOT / target
    return target.resolve()


def render_dependency_audit_panel(default_target, key_prefix):
    st.markdown(
        """
        <section class="intake-panel">
            <h3>Auditoria de dependências</h3>
            <p>Inventário local e consulta opcional à OSV</p>
        </section>
        """,
        unsafe_allow_html=True,
    )
    st.caption("A consulta envia apenas nome, ecossistema e versão exata. Código-fonte não é enviado.")
    target_col, action_col = st.columns([4, 1])
    with target_col:
        target_value = st.text_input(
            "Pasta do projeto ou manifest",
            value=str(default_target),
            key=f"{key_prefix}_target",
        )
        consent = st.checkbox(
            "Confirmo a consulta externa à OSV",
            value=False,
            key=f"{key_prefix}_consent",
        )
    with action_col:
        timeout = st.number_input(
            "Timeout",
            min_value=1,
            max_value=60,
            value=15,
            key=f"{key_prefix}_timeout",
        )
        run_audit = st.button(
            "Auditar dependências",
            type="primary",
            width="stretch",
            disabled=not consent,
            key=f"{key_prefix}_run",
        )

    if run_audit:
        target_path = resolve_dashboard_path(target_value)
        if not target_path.exists():
            st.error(f"Caminho não encontrado: {target_path}")
        else:
            try:
                with st.spinner("Consultando advisories para versões exatas"):
                    run_dependency_audit(target_path, int(timeout))
                st.rerun()
            except core.dependency_audit.DependencyAuditError as error:
                st.error(str(error))

    audit = st.session_state.get("dependency_audit_result")
    if not audit:
        return

    summary = audit.get("summary", {})
    st.divider()
    metric_cols = st.columns(4)
    with metric_cols[0]:
        metric_card("Componentes", summary.get("components_discovered", 0), "#1e3a8a")
    with metric_cols[1]:
        metric_card("Consultados", summary.get("components_checked", 0), "#2563eb")
    with metric_cols[2]:
        metric_card("Afetados", summary.get("components_affected", 0), "#dc2626")
    with metric_cols[3]:
        metric_card("Advisories", summary.get("advisories_found", 0), "#b45309")

    st.caption(f"Alvo auditado: {st.session_state.get('dependency_audit_target', '')}")
    advisory_df = dependency_advisory_frame(audit)
    if advisory_df.empty:
        st.success("Nenhum advisory foi retornado para as versões exatas consultadas.")
    else:
        st.subheader("Advisories encontrados")
        st.dataframe(advisory_df, width="stretch", hide_index=True)

    skipped = audit.get("skipped_components", [])
    if skipped:
        with st.expander("Componentes não consultados", expanded=False):
            st.caption("Versões não exatas não são consultadas para evitar resultados imprecisos.")
            st.dataframe(pd.DataFrame(skipped), width="stretch", hide_index=True)

    report_col_1, report_col_2 = st.columns(2)
    with report_col_1:
        st.download_button(
            "Baixar relatório HTML",
            data=st.session_state.get("dependency_audit_html", ""),
            file_name="hermes_dependency_audit.html",
            mime="text/html",
            width="stretch",
            key=f"{key_prefix}_download_html",
        )
    with report_col_2:
        st.download_button(
            "Baixar relatório JSON",
            data=json.dumps(audit, indent=2, ensure_ascii=False),
            file_name="hermes_dependency_audit.json",
            mime="application/json",
            width="stretch",
            key=f"{key_prefix}_download_json",
        )


def clear_analysis_state():
    for key in [
        "scan_result",
        "scan_target",
        "scan_mode",
        "html_report_path",
        "analyzed_file",
        "dependency_audit_result",
        "dependency_audit_target",
        "dependency_audit_html",
    ]:
        st.session_state.pop(key, None)


def ensure_columns(df):
    defaults = {
        "type": "",
        "category": "General",
        "severity": "LOW",
        "file": "",
        "line": 0,
        "owasp": "",
        "cwe": "",
        "confidence": "MEDIUM",
        "evidence": "",
        "description": "",
        "recommendation": "",
        "function": "",
        "variable": "",
        "rule_id": "",
        "source": "",
        "sink": "",
        "data_flow": [],
        "validation_status": "needs_review",
        "confidence_reason": "",
        "fix_suggestion": "",
        "introduced_in_diff": False,
        "cvss_score": 0.0,
        "cvss_severity": "Unknown",
        "cvss_vector": "N/A",
        "cvss_version": "CVSS v4.0 estimado",
        "fingerprint": "",
        "baseline_status": "new",
    }

    for column, default in defaults.items():
        if column not in df.columns:
            df[column] = default

    return df


def short_file_name(value):
    if not value:
        return ""
    return Path(str(value)).name


def normalize_file_column(df):
    if not df.empty and "file" in df:
        df["file"] = df["file"].apply(short_file_name)
    return df


def metric_card(title, value, accent="#1d4ed8"):
    st.markdown(
        f"""
        <div class="metric-card" style="border-top-color:{accent};">
            <span class="metric-label">{title}</span>
            <strong>{value}</strong>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_donut(data, names, values, title, color_map=None):
    if not st.session_state.get("show_telemetry_charts", True):
        return

    if data.empty:
        st.info("Sem dados para este gráfico.")
        return

    fig = px.pie(
        data,
        names=names,
        values=values,
        hole=0.58,
        color=names if color_map else None,
        color_discrete_map=color_map,
    )
    fig.update_traces(
        textposition="inside",
        textinfo="percent+label",
        marker_line_width=1,
        marker_line_color="#0f172a",
        hovertemplate="%{label}<br>Qtd: %{value}<br>%{percent}<extra></extra>",
    )
    fig.update_layout(
        title=dict(text=title, font=dict(size=14)),
        margin=dict(l=8, r=8, t=46, b=8),
        showlegend=True,
        legend=dict(orientation="h", y=-0.14, x=0, font=dict(size=10)),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        height=260,
    )
    st.plotly_chart(fig, use_container_width=True)


def render_finding_detail(finding, index):
    classification = severity_badge(finding.severity)
    file_name = short_file_name(getattr(finding, "file", ""))
    with st.expander(f"{index}. {finding.vuln_type} - {classification} - {file_name}:{finding.line}"):
        st.markdown(
            severity_badge_html(finding.severity)
            + badge(getattr(finding, "category", "General"), "category")
            + badge(f"Confiança: {getattr(finding, 'confidence', 'MEDIUM')}", "confidence"),
            unsafe_allow_html=True,
        )
        detail_left, detail_right = st.columns(2)
        with detail_left:
            st.write(f"**Tipo:** {finding.vuln_type}")
            st.write(f"**Categoria:** {getattr(finding, 'category', 'General')}")
            st.write(f"**Severidade:** {finding.severity}")
            st.write(f"**Gravidade visual:** {visual_risk_level(finding.severity)}")
            st.write(f"**Arquivo:** {file_name}")
            st.write(f"**Linha:** {finding.line}")
        with detail_right:
            st.write(f"**OWASP:** {getattr(finding, 'owasp', '')}")
            st.write(f"**CWE:** {getattr(finding, 'cwe', '')}")
            st.write(f"**Confiança:** {getattr(finding, 'confidence', 'MEDIUM')}")
            st.write(f"**Validação:** {getattr(finding, 'validation_status', 'needs_review')}")
            st.write(f"**Regra:** {getattr(finding, 'rule_id', '')}")
            st.write(f"**CVSS Score:** {getattr(finding, 'cvss_score', 0.0)}")
            st.write(f"**CVSS Severity:** {getattr(finding, 'cvss_severity', 'Unknown')}")
            st.write(f"**CVSS Vector:** {getattr(finding, 'cvss_vector', 'N/A')}")
            st.write(f"**CVSS Version:** {getattr(finding, 'cvss_version', 'CVSS v4.0 estimado')}")

        st.markdown("**Evidência**")
        st.code(getattr(finding, "evidence", "") or "Sem evidência registrada.", language="text")
        st.write(f"**Descrição:** {getattr(finding, 'description', '')}")
        st.write(f"**Recomendação:** {getattr(finding, 'recommendation', '')}")
        st.caption("Pontuação CVSS estimada com base em heurística SAST; valide manualmente antes de priorizar correções.")
        fix_suggestion = getattr(finding, "fix_suggestion", "")
        if fix_suggestion:
            st.write(f"**Sugestão prática:** {fix_suggestion}")
        confidence_reason = getattr(finding, "confidence_reason", "")
        if confidence_reason:
            st.write(f"**Motivo da confiança:** {confidence_reason}")

        data_flow = getattr(finding, "data_flow", []) or []
        if data_flow:
            st.markdown("**Caminho do Risco**")
            for step in data_flow:
                if isinstance(step, dict):
                    st.write(f"- **{step.get('stage', 'Etapa')}:** {step.get('detail', '')}")
                else:
                    st.write(f"- {step}")
            st.write(f"**Impacto:** {getattr(finding, 'description', '')}")


def render_url_surface_overview(url_audit_metadata):
    surface = url_audit_metadata.get("surface_inventory", {})
    if not surface:
        return

    counts = surface.get("counts", {})
    st.subheader("Superfície observada")
    st.caption(
        f"Origem principal: {surface.get('primary_origin', '')} | "
        f"URL final: {url_audit_metadata.get('final_url', '')}"
    )

    metric_cols = st.columns(4)
    with metric_cols[0]:
        metric_card("Score de superfície", surface.get("attack_surface_score", 0), "#1d4ed8")
    with metric_cols[1]:
        metric_card("Hosts relacionados", counts.get("related_hosts", 0), "#0f766e")
    with metric_cols[2]:
        metric_card("Rotas observadas", counts.get("routes", 0), "#9333ea")
    with metric_cols[3]:
        metric_card("Origens externas", counts.get("external_origins", 0), "#ea580c")

    support_cols = st.columns(3)
    with support_cols[0]:
        st.write("**Postura:** " + surface.get("attack_surface_posture", "N/A"))
        st.write("**Redirects:** " + str(len(url_audit_metadata.get("redirect_chain", []))))
    with support_cols[1]:
        st.write("**Bundles analisados:** " + str(url_audit_metadata.get("assets_fetched", 0)))
        st.write("**Artefatos passivos:** " + str(counts.get("passive_resources", 0)))
    with support_cols[2]:
        st.write("**APIs observadas:** " + str(counts.get("api_surfaces", 0)))
        st.write("**Admin aparente:** " + str(counts.get("admin_surfaces", 0)))
        st.write("**Hosts públicos:** " + str(counts.get("public_subdomains", 0)))

    signals = surface.get("exposure_signals", [])
    if signals:
        st.markdown("**Sinais passivos**")
        for signal in signals:
            st.write(f"- {signal.get('title', '')}: {signal.get('detail', '')}")


def render_url_surface_details(url_audit_metadata):
    surface = url_audit_metadata.get("surface_inventory", {})
    if not surface:
        st.info("Sem inventário passivo de superfície para esta URL.")
        return

    route_tab, signal_tab, tech_tab, passive_tab = st.tabs(
        ["Rotas", "Sinais", "Fingerprint", "Artefatos passivos"]
    )

    with route_tab:
        routes = surface.get("routes", [])
        if not routes:
            st.info("Nenhuma rota adicional foi observada.")
        else:
            routes_df = pd.DataFrame(
                [
                    {
                        "Categoria": route.get("category", "route"),
                        "URL": route.get("url", ""),
                        "Origem": route.get("origin", ""),
                        "Fontes": ", ".join(route.get("sources", [])),
                    }
                    for route in routes
                ]
            )
            st.dataframe(routes_df, width="stretch", hide_index=True)

    with signal_tab:
        signals = surface.get("exposure_signals", [])
        if not signals:
            st.info("Nenhum sinal adicional de superfície foi observado.")
        else:
            signals_df = pd.DataFrame(
                [
                    {
                        "Severidade": signal.get("severity", "info"),
                        "Sinal": signal.get("title", ""),
                        "Detalhe": signal.get("detail", ""),
                    }
                    for signal in signals
                ]
            )
            st.dataframe(signals_df, width="stretch", hide_index=True)

    with tech_tab:
        fingerprints = surface.get("technology_fingerprints", [])
        subdomains = surface.get("subdomains", [])
        public_subdomains = surface.get("public_subdomains", [])
        external_origins = surface.get("external_origins", [])
        tech_col_1, tech_col_2 = st.columns(2)
        with tech_col_1:
            st.write("**Fingerprint de tecnologia**")
            if fingerprints:
                for fingerprint in fingerprints:
                    st.write(f"- {fingerprint}")
            else:
                st.caption("Nenhum fingerprint conservador identificado.")
        with tech_col_2:
            st.write("**Hosts e origens observadas**")
            st.write("Subdomínios/hosts relacionados: " + (", ".join(subdomains) or "Nenhum"))
            st.write("Subdomínios públicos enriquecidos: " + (", ".join(public_subdomains) or "Nenhum"))
            st.write("Origens externas: " + (", ".join(external_origins) or "Nenhuma"))

    with passive_tab:
        passive_resources = surface.get("passive_resources", [])
        public_enrichment = surface.get("public_enrichment", [])
        if passive_resources:
            passive_df = pd.DataFrame(
                [
                    {
                        "Tipo": resource.get("kind", ""),
                        "URL": resource.get("url", ""),
                        "Status": resource.get("status", 0),
                        "Rotas descobertas": resource.get("routes_discovered", 0),
                    }
                    for resource in passive_resources
                ]
            )
            st.write("**Artefatos locais observados**")
            st.dataframe(passive_df, width="stretch", hide_index=True)
        else:
            st.info("Nenhum artefato passivo adicional respondeu com sucesso.")

        if public_enrichment:
            enrichment_df = pd.DataFrame(
                [
                    {
                        "Fonte": resource.get("kind", ""),
                        "URL": resource.get("url", ""),
                        "Status": resource.get("status", 0),
                        "Hosts descobertos": resource.get("hosts_discovered", 0),
                        "Truncado": "sim" if resource.get("truncated") else "não",
                    }
                    for resource in public_enrichment
                ]
            )
            st.write("**Fontes públicas consultadas**")
            st.dataframe(enrichment_df, width="stretch", hide_index=True)


st.set_page_config(page_title="Hermes SAST Dashboard", page_icon="🛡️", layout="wide")

st.markdown(
    """
    <style>
        :root {
            color-scheme: light !important;
            --hermes-bg: #f6f8fb;
            --hermes-surface: #ffffff;
            --hermes-surface-raised: #ffffff;
            --hermes-surface-muted: #eef3f8;
            --hermes-text: #111827;
            --hermes-heading: #0f172a;
            --hermes-muted: #5f6f82;
            --hermes-border: #d9e2ec;
            --hermes-accent: #2563eb;
            --hermes-accent-strong: #1e40af;
            --hermes-danger: #dc2626;
            --hermes-warning: #f97316;
            --hermes-success: #0f766e;
            --hermes-shadow: 0 12px 32px rgba(15, 23, 42, 0.08);
            --hermes-shadow-soft: 0 8px 18px rgba(15, 23, 42, 0.06);
        }

        .stApp {
            background: var(--hermes-bg);
            color: var(--hermes-text);
        }

        html, body, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
            background: var(--hermes-bg);
            color: var(--hermes-text);
        }

        [data-testid="stHeader"] {
            background: var(--hermes-bg);
        }

        .stApp p,
        .stApp li,
        .stApp label,
        [data-testid="stMarkdownContainer"] {
            color: var(--hermes-text);
        }

        [data-testid="stSidebar"] {
            display: none;
        }

        [data-testid="collapsedControl"] {
            display: none;
        }

        .block-container {
            max-width: 1120px;
            margin: 0 auto;
            padding-top: 24px;
            padding-bottom: 40px;
        }

        .product-brand {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 18px;
            padding: 24px 28px;
            margin-bottom: 16px;
            background: linear-gradient(120deg, #102332, #176b87 58%, #25756a);
            border: 0;
            border-radius: 8px;
            box-shadow: var(--hermes-shadow);
        }

        .brand-lockup {
            display: flex;
            align-items: center;
            gap: 12px;
            min-width: 0;
        }

        .brand-mark {
            display: grid;
            place-items: center;
            width: 42px;
            height: 42px;
            border: 1px solid rgba(255, 255, 255, 0.32);
            border-radius: 8px;
            color: #ffffff;
            font-size: 22px;
            font-weight: 900;
            background: rgba(255, 255, 255, 0.12);
        }

        .brand-copy h1 {
            margin: 0;
            color: #f8fafc;
            font-size: 22px;
            letter-spacing: 0;
        }

        .brand-copy p {
            margin: 3px 0 0;
            color: #94a3b8;
            font-size: 12px;
            font-weight: 800;
            text-transform: uppercase;
        }

        .brand-tags {
            display: flex;
            flex-wrap: wrap;
            justify-content: flex-end;
            gap: 8px;
        }

        .brand-tags span {
            padding: 6px 9px;
            border: 1px solid rgba(255, 255, 255, 0.24);
            border-radius: 8px;
            color: rgba(255, 255, 255, 0.84);
            font-size: 11px;
            font-weight: 800;
            text-transform: uppercase;
            background: rgba(15, 23, 42, 0.24);
        }

        .main-header {
            padding: 18px;
            background: var(--hermes-surface-raised);
            border: 1px solid var(--hermes-border);
            border-radius: 8px;
            box-shadow: var(--hermes-shadow-soft);
            margin-bottom: 14px;
        }

        .main-header h1 {
            margin: 0;
            font-size: 22px;
            color: var(--hermes-heading);
            letter-spacing: 0;
        }

        .main-header p {
            margin: 8px 0 0;
            color: var(--hermes-muted);
            font-size: 15px;
        }

        .target-pill {
            display: inline-block;
            margin-top: 14px;
            padding: 8px 12px;
            border-radius: 999px;
            background: color-mix(in srgb, var(--hermes-accent) 18%, transparent);
            color: var(--hermes-accent-strong);
            font-weight: 700;
            font-size: 13px;
        }

        .section-anchor {
            display: block;
            height: 1px;
            scroll-margin-top: 18px;
        }

        @media (max-width: 760px) {
            .product-brand {
                align-items: flex-start;
                flex-direction: column;
            }

            .brand-tags {
                justify-content: flex-start;
            }

            .status-strip {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
        }

        .metric-card {
            min-height: 104px;
            padding: 16px;
            background: var(--hermes-surface-raised);
            border: 1px solid var(--hermes-border);
            border-top: 4px solid var(--hermes-accent);
            border-radius: 8px;
            box-shadow: var(--hermes-shadow-soft);
        }

        .metric-card .metric-label {
            display: block;
            color: var(--hermes-muted);
            font-size: 12px;
            font-weight: 800;
            letter-spacing: 0;
            text-transform: uppercase;
            margin-bottom: 10px;
        }

        .metric-card strong {
            color: var(--hermes-heading);
            font-size: 30px;
            line-height: 1;
        }

        .executive-box {
            padding: 22px;
            background: var(--hermes-surface-raised);
            border: 1px solid var(--hermes-border);
            border-left: 5px solid var(--hermes-accent);
            border-radius: 8px;
            box-shadow: var(--hermes-shadow-soft);
        }

        .executive-box h3 {
            margin-top: 0;
            color: var(--hermes-heading);
        }

        .executive-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 12px;
        }

        .executive-item {
            padding: 12px;
            background: var(--hermes-surface-muted);
            border: 1px solid var(--hermes-border);
            border-radius: 8px;
        }

        .executive-item span {
            display: block;
            color: var(--hermes-muted);
            font-size: 12px;
            font-weight: 800;
            text-transform: uppercase;
        }

        .executive-item strong {
            display: block;
            margin-top: 4px;
            color: var(--hermes-heading);
        }

        .stButton > button,
        .stDownloadButton > button {
            border-radius: 8px;
            border: 1px solid var(--hermes-accent);
            background: var(--hermes-accent);
            color: #ffffff;
            font-weight: 800;
        }

        .stButton > button:hover,
        .stDownloadButton > button:hover {
            border-color: var(--hermes-accent-strong);
            background: var(--hermes-accent-strong);
            color: #ffffff;
        }

        div[data-baseweb="input"] > div,
        div[data-baseweb="select"] > div {
            background: var(--hermes-surface-raised) !important;
            border-color: var(--hermes-border) !important;
            color: var(--hermes-text) !important;
        }

        div[data-baseweb="input"] input,
        div[data-baseweb="select"] input,
        div[data-baseweb="select"] [data-testid="stMarkdownContainer"],
        div[data-baseweb="select"] [data-testid="stMarkdownContainer"] p {
            color: var(--hermes-text) !important;
        }

        [data-baseweb="button-group"] {
            background: var(--hermes-surface-muted);
            border: 1px solid var(--hermes-border);
            border-radius: 8px;
            padding: 3px;
        }

        button[kind="segmented_control"] {
            background: transparent !important;
            border: 0 !important;
            border-radius: 6px !important;
            color: var(--hermes-muted) !important;
            box-shadow: none !important;
        }

        button[kind="segmented_control"] [data-testid="stMarkdownContainer"],
        button[kind="segmented_control"] [data-testid="stMarkdownContainer"] p {
            color: var(--hermes-muted) !important;
        }

        button[kind="segmented_controlActive"] {
            background: var(--hermes-accent) !important;
            border: 0 !important;
            border-radius: 6px !important;
            color: #ffffff !important;
        }

        button[kind="segmented_controlActive"] [data-testid="stMarkdownContainer"],
        button[kind="segmented_controlActive"] [data-testid="stMarkdownContainer"] p {
            color: #ffffff !important;
        }

        button[kind="segmented_control"]:hover {
            background: color-mix(in srgb, var(--hermes-accent) 12%, transparent) !important;
            color: var(--hermes-accent-strong) !important;
        }

        [data-testid="stFileUploaderDropzone"] {
            background: var(--hermes-surface-muted) !important;
            border: 1px dashed var(--hermes-border) !important;
            border-radius: 8px !important;
        }

        [data-testid="stFileUploaderDropzone"] button {
            background: var(--hermes-surface-raised) !important;
            border: 1px solid var(--hermes-accent) !important;
            color: var(--hermes-accent-strong) !important;
            border-radius: 6px !important;
        }

        [data-testid="stFileUploaderDropzone"] button:hover {
            background: var(--hermes-accent) !important;
            color: #ffffff !important;
        }

        [data-testid="stFileUploaderDropzoneInstructions"],
        [data-testid="stFileUploaderDropzoneInstructions"] * {
            color: var(--hermes-muted) !important;
        }

        [data-testid="stDataFrame"] {
            border: 1px solid var(--hermes-border);
            border-radius: 8px;
            overflow: hidden;
            box-shadow: var(--hermes-shadow-soft);
        }

        div[data-testid="stExpander"] {
            background: var(--hermes-surface-raised);
            border: 1px solid var(--hermes-border);
            border-radius: 8px;
            box-shadow: var(--hermes-shadow-soft);
        }

        .upload-panel {
            padding: 14px 16px;
            background: var(--hermes-surface-raised);
            border: 1px solid var(--hermes-border);
            border-left: 4px solid var(--hermes-accent);
            border-radius: 8px;
            margin: 0 0 12px;
            text-align: left;
            box-shadow: var(--hermes-shadow-soft);
        }

        .upload-panel strong {
            display: block;
            color: var(--hermes-heading);
            font-size: 18px;
            margin-bottom: 4px;
        }

        .upload-panel span {
            color: var(--hermes-muted);
            font-size: 12px;
            font-weight: 700;
            text-transform: uppercase;
        }

        .intake-panel {
            min-height: 70px;
            padding: 12px;
            background: var(--hermes-surface-raised);
            border: 1px solid var(--hermes-border);
            border-top: 3px solid var(--hermes-accent);
            border-radius: 8px;
            box-shadow: var(--hermes-shadow-soft);
        }

        .intake-panel h3 {
            margin: 0 0 8px;
            font-size: 15px;
            color: var(--hermes-heading);
        }

        .intake-panel p {
            margin: 0;
            color: var(--hermes-muted);
            font-size: 12px;
            font-weight: 700;
            text-transform: uppercase;
        }

        .status-strip {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 8px;
            margin-bottom: 12px;
        }

        .status-cell {
            padding: 10px 12px;
            background: #151b23;
            border: 1px solid #2d3748;
            border-radius: 8px;
        }

        .status-cell span {
            display: block;
            color: #94a3b8;
            font-size: 11px;
            font-weight: 800;
            text-transform: uppercase;
        }

        .status-cell strong {
            display: block;
            margin-top: 3px;
            color: #f8fafc;
            font-size: 14px;
        }

        .upload-meta {
            padding: 16px;
            background: var(--hermes-surface-muted);
            border: 1px solid var(--hermes-border);
            border-radius: 8px;
            text-align: left;
        }

        .upload-meta span {
            display: block;
            color: var(--hermes-muted);
            font-size: 12px;
            font-weight: 800;
            text-transform: uppercase;
        }

        .upload-meta strong {
            color: #0f172a;
            font-size: 18px;
        }

        .secondary-panel {
            max-width: 860px;
            margin: 0 auto 24px;
            padding: 20px;
            background: var(--hermes-surface-muted);
            border: 1px solid var(--hermes-border);
            border-radius: 8px;
        }

        .secondary-panel h3 {
            margin-top: 0;
            margin-bottom: 4px;
        }

        .secondary-panel p {
            margin-top: 0;
            color: var(--hermes-muted);
        }

        h2, h3 {
            color: var(--hermes-heading);
            letter-spacing: 0;
        }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    """
    <section class="product-brand">
        <div class="brand-lockup">
            <div class="brand-mark">H</div>
            <div class="brand-copy">
                <h1>Hermes SAST</h1>
                <p>Console de análise</p>
            </div>
        </div>
        <div class="brand-tags">
            <span>local</span>
            <span>SAST</span>
            <span>CI</span>
        </div>
    </section>
    """,
    unsafe_allow_html=True,
)

if "scan_result" not in st.session_state and "dependency_audit_result" not in st.session_state:
    st.markdown(
        """
        <section class="upload-panel">
            <strong>Nova análise</strong>
            <span>Escolha uma categoria</span>
        </section>
        """,
        unsafe_allow_html=True,
    )

    intake_category = st.segmented_control(
        "Categoria de análise",
        ["Código", "URL", "Dependências"],
        default="Código",
        selection_mode="single",
        key="intake_category",
        label_visibility="collapsed",
    ) or "Código"

    if intake_category == "Código":
        file_tab, directory_tab, sample_tab = st.tabs(["Arquivo", "Diretório", "Amostras"])
        with file_tab:
            uploaded_file = st.file_uploader("Arquivo para análise", type=UPLOAD_TYPES)
            upload_scan_mode = st.radio("Profundidade", ["quick", "deep"], horizontal=True, key="upload_scan_mode")
            if uploaded_file is not None:
                st.caption(f"{detect_file_type(uploaded_file.name)} · {format_file_size(uploaded_file.size)}")
                if st.button("Analisar arquivo", type="primary", width="stretch"):
                    selected_path = save_uploaded_file(uploaded_file)
                    run_analysis(selected_path, uploaded_file.name, upload_scan_mode, uploaded_file=uploaded_file)
                    st.rerun()
            else:
                st.caption("Tipos suportados: .py, .html e .js")

        with directory_tab:
            directory_input = st.text_input("Pasta do projeto", value=str(PROJECT_ROOT / "samples"))
            directory_mode = st.radio("Profundidade", ["quick", "deep"], horizontal=True, key="directory_scan_mode")
            if st.button("Analisar diretório", type="primary", width="stretch"):
                selected_path = Path(directory_input)
                if not selected_path.is_absolute():
                    selected_path = PROJECT_ROOT / selected_path
                if not selected_path.exists():
                    st.error(f"Caminho não encontrado: {selected_path}")
                else:
                    run_analysis(selected_path, selected_path, directory_mode)
                    st.rerun()

        with sample_tab:
            sample_label = st.selectbox("Amostra", list(SAMPLE_TARGETS.keys()))
            sample_mode = st.radio("Profundidade", ["quick", "deep"], horizontal=True, key="sample_scan_mode")
            if st.button("Analisar amostra", type="primary", width="stretch"):
                selected_path = SAMPLE_TARGETS[sample_label]
                run_analysis(selected_path, f"{sample_label} ({selected_path})", sample_mode)
                st.rerun()

    if intake_category == "URL":
        st.subheader("Auditoria de URL")
        st.caption("Página pública, redirects e bundles.")
        url_col_1, url_col_2 = st.columns([4, 1])
        with url_col_1:
            url_input = st.text_input("URL", placeholder="https://app.exemplo.com/login")
            with st.expander("Opções avançadas", expanded=False):
                url_options_col_1, url_options_col_2 = st.columns(2)
                with url_options_col_1:
                    include_third_party_assets = st.checkbox("Bundles de terceiros", value=False)
                    enable_public_enrichment = st.checkbox("Expandir ativos públicos", value=True)
                    url_timeout = st.number_input("Timeout (segundos)", min_value=1, max_value=60, value=core.url_audit.DEFAULT_URL_AUDIT_OPTIONS.timeout)
                    url_max_assets = st.number_input("Máximo de bundles", min_value=0, max_value=200, value=core.url_audit.DEFAULT_URL_AUDIT_OPTIONS.max_assets)
                with url_options_col_2:
                    allow_private_network = st.checkbox("Permitir rede privada", value=False)
                    url_max_redirects = st.number_input("Máximo de redirects", min_value=0, max_value=20, value=core.url_audit.DEFAULT_URL_AUDIT_OPTIONS.max_redirects)
                    url_max_response_kb = st.number_input("Resposta máxima (KB)", min_value=64, max_value=10240, value=core.url_audit.DEFAULT_URL_AUDIT_OPTIONS.max_response_bytes // 1024)
                    url_max_public_hosts = st.number_input("Máximo de hosts públicos", min_value=0, max_value=100, value=core.url_audit.DEFAULT_URL_AUDIT_OPTIONS.max_enriched_hosts)
        with url_col_2:
            run_url_button = st.button("Auditar URL", type="primary", width="stretch")

        if run_url_button:
            if not url_input.strip():
                st.error("Informe uma URL HTTP(S) para iniciar a auditoria.")
            else:
                try:
                    options = core.url_audit.UrlAuditOptions(
                        timeout=int(url_timeout),
                        max_redirects=int(url_max_redirects),
                        max_assets=int(url_max_assets),
                        max_response_bytes=int(url_max_response_kb) * 1024,
                        include_third_party_assets=include_third_party_assets,
                        allow_private_network=allow_private_network,
                        enable_public_enrichment=enable_public_enrichment,
                        max_enriched_hosts=int(url_max_public_hosts),
                    )
                    with st.spinner("Hermes analisando frontend público"):
                        run_url_analysis(url_input.strip(), options)
                    st.rerun()
                except core.url_audit.UrlAuditError as error:
                    st.error(str(error))

    if intake_category == "Dependências":
        render_dependency_audit_panel(PROJECT_ROOT, "initial_dependency_audit")
    st.stop()

if "scan_result" not in st.session_state:
    st.markdown(
        """
        <section class="main-header">
            <h1>Auditoria de dependências</h1>
            <span class="target-pill">Relatórios e advisories da OSV</span>
        </section>
        """,
        unsafe_allow_html=True,
    )
    if st.button("Nova análise", width="stretch", key="dependency_audit_new_analysis"):
        clear_analysis_state()
        st.rerun()
    render_dependency_audit_panel(
        st.session_state.get("dependency_audit_target", PROJECT_ROOT),
        "standalone_dependency_audit",
    )
    st.stop()

result = st.session_state["scan_result"]
findings = result["findings"]
metadata = result["metadata"]

target_text = st.session_state.get("scan_target", "Análise concluída")
st.markdown(
    f"""
    <section class="main-header">
        <h1>Análise concluída</h1>
        <span class="target-pill">Alvo analisado: {target_text}</span>
    </section>
    """,
    unsafe_allow_html=True,
)

control_col_1, control_col_2 = st.columns([5, 1])
with control_col_1:
    active_console_view = st.segmented_control(
        "Navegação da análise",
        ["Resumo", "Cobertura OWASP", "Resultados", "Findings", "Dependências", "Exportar"],
        default="Resumo",
        selection_mode="single",
        key="active_console_view",
        label_visibility="collapsed",
    )
    active_console_view = active_console_view or "Resumo"
with control_col_2:
    if st.button("Nova análise", width="stretch"):
        clear_analysis_state()
        st.rerun()

if active_console_view == "Dependências":
    render_dependency_audit_panel(PROJECT_ROOT, "scan_dependency_audit")
    st.stop()

findings_data = [finding.to_dict() for finding in findings]
df = pd.DataFrame(findings_data)
df = ensure_columns(df)
df = normalize_file_column(df)
url_audit_metadata = metadata.get("url_audit", {})
has_url_surface_data = bool(url_audit_metadata.get("surface_inventory"))

if not df.empty:
    df["classification"] = df["severity"].apply(severity_badge)
    df["risk_level"] = df["severity"].apply(visual_risk_level)
    df["cvss_score"] = pd.to_numeric(df["cvss_score"], errors="coerce").fillna(0.0)
    df["cvss_band"] = df["cvss_score"].apply(cvss_band)

total_findings = len(findings)
critical_count = count_severity(findings, "CRITICAL")
high_count = count_severity(findings, "HIGH")
grave_count = critical_count + high_count
medium_count = count_severity(findings, "MEDIUM")
low_count = count_severity(findings, "LOW")
highest_cvss_score, highest_cvss_type = highest_cvss_info(df)

if active_console_view == "Resumo":
    st.markdown('<span id="painel" class="section-anchor"></span>', unsafe_allow_html=True)
    metric_cols = st.columns(4)
    with metric_cols[0]:
        metric_card("Total de Riscos", total_findings, "#1e3a8a")
    with metric_cols[1]:
        metric_card("Graves", grave_count, "#dc2626")
    with metric_cols[2]:
        metric_card("Score Projeto", metadata.get("project_score", 100), "#0f766e")
    with metric_cols[3]:
        metric_card("Maior CVSS", f"{highest_cvss_score:.1f}", "#7f1d1d")

    if url_audit_metadata:
        st.divider()
        render_url_surface_overview(url_audit_metadata)

coverage = metadata.get("owasp_coverage", {})
coverage_summary = coverage.get("summary", {})
coverage_df = owasp_coverage_frame(metadata)

if active_console_view == "Cobertura OWASP":
    st.subheader("Cobertura OWASP")
    coverage_cols = st.columns(4)
    with coverage_cols[0]:
        metric_card("Controles Mapeados", coverage_summary.get("covered_controls", 0), "#2563eb")
    with coverage_cols[1]:
        metric_card("Com Achado", coverage_summary.get("detected_controls", 0), "#dc2626")
    with coverage_cols[2]:
        metric_card("Regras Hermes", coverage_summary.get("covered_rules", 0), "#0f766e")
    with coverage_cols[3]:
        metric_card("Regras Acionadas", coverage_summary.get("detected_rules", 0), "#f97316")

    if coverage_df.empty:
        st.info("Sem dados de cobertura OWASP para este scan.")
    else:
        st.dataframe(coverage_df, width="stretch", hide_index=True)

introduced_count = metadata.get("introduced_findings_count", 0)
if active_console_view == "Resumo" and introduced_count:
    st.subheader("Riscos introduzidos")
    intro_col_1, intro_col_2, intro_col_3 = st.columns(3)
    intro_col_1.metric("Findings novos", introduced_count)
    intro_col_2.metric("Arquivos alterados", len(metadata.get("changed_files", [])))
    intro_col_3.metric("Modo", metadata.get("scan_mode", "deep"))
    changed_files = metadata.get("changed_files", [])
    if changed_files:
        st.write("Arquivos alterados: " + ", ".join(changed_files))

if df.empty and not has_url_surface_data:
    st.info("Nenhum finding encontrado.")
    st.stop()

selected_risk_levels = ["Grave", "Médio", "Baixo"]
selected_validation = sorted(df["validation_status"].unique())
selected_categories = sorted(df["category"].unique())
selected_files = sorted(df["file"].unique())
selected_types = sorted(df["type"].unique())
selected_baseline = sorted(df["baseline_status"].unique())

if active_console_view in {"Resultados", "Findings", "Exportar"}:
    st.markdown('<span id="filtros" class="section-anchor"></span>', unsafe_allow_html=True)
    with st.expander("Filtros de triagem", expanded=False):
        filter_col_1, filter_col_2, filter_col_3 = st.columns(3)
        with filter_col_1:
            selected_risk_levels = st.multiselect("Gravidade", selected_risk_levels, default=selected_risk_levels)
            selected_validation = st.multiselect(
                "Confiança/Validação",
                selected_validation,
                default=selected_validation,
            )
        with filter_col_2:
            selected_categories = st.multiselect("Categoria", selected_categories, default=selected_categories)
            selected_files = st.multiselect("Arquivo", selected_files, default=selected_files)
        with filter_col_3:
            selected_types = st.multiselect("Tipo de vulnerabilidade", selected_types, default=selected_types)
            selected_baseline = st.multiselect(
                "Baseline",
                selected_baseline,
                default=selected_baseline,
            )

selected_severities = []
for risk_level in selected_risk_levels:
    selected_severities.extend(severity_filter_values(risk_level))

filtered_df = df[
    df["severity"].isin(selected_severities)
    & df["category"].isin(selected_categories)
    & df["type"].isin(selected_types)
    & df["file"].isin(selected_files)
    & df["validation_status"].isin(selected_validation)
    & df["baseline_status"].isin(selected_baseline)
]

filtered_findings = [
    finding
    for finding in findings
    if finding.severity in selected_severities
    and getattr(finding, "category", "General") in selected_categories
    and finding.vuln_type in selected_types
    and short_file_name(finding.file) in selected_files
    and getattr(finding, "validation_status", "needs_review") in selected_validation
    and getattr(finding, "baseline_status", "new") in selected_baseline
]

if active_console_view in {"Resultados", "Findings", "Exportar"}:
    st.divider()

risk_level_colors = {
    "Grave": "#dc2626",
    "Médio": "#f97316",
    "Baixo": "#0f766e",
}

if active_console_view == "Resultados":
    st.markdown('<span id="resultados" class="section-anchor"></span>', unsafe_allow_html=True)
    with st.container():
        st.subheader("Distribuição dos riscos")
        validation_colors = {
            "likely_true_positive": "#dc2626",
            "needs_review": "#f97316",
            "false_positive": "#0f766e",
        }
        baseline_colors = {"new": "#dc2626", "known": "#2563eb"}
        cvss_colors = {
            "Critical": "#7f1d1d",
            "High": "#dc2626",
            "Medium": "#f97316",
            "Low": "#0f766e",
            "None": "#64748b",
            "Unknown": "#94a3b8",
        }

        telemetry_row_1 = st.columns(3)
        with telemetry_row_1[0]:
            render_donut(value_counts_frame(filtered_df, "risk_level", order=["Grave", "Médio", "Baixo"]), "risk_level", "count", "Severidade", risk_level_colors)
        with telemetry_row_1[1]:
            render_donut(value_counts_frame(filtered_df, "category", limit=6), "category", "count", "Categoria")
        with telemetry_row_1[2]:
            render_donut(value_counts_frame(filtered_df, "type", limit=6), "type", "count", "Tipo")

        if url_audit_metadata:
            st.divider()
            render_url_surface_details(url_audit_metadata)

        with st.expander("Diagnóstico técnico", expanded=False):
            telemetry_row_2 = st.columns(3)
            with telemetry_row_2[0]:
                render_donut(value_counts_frame(filtered_df, "validation_status"), "validation_status", "count", "Validação", validation_colors)
            with telemetry_row_2[1]:
                render_donut(value_counts_frame(filtered_df, "baseline_status", order=["new", "known"]), "baseline_status", "count", "Baseline")
            with telemetry_row_2[2]:
                render_donut(value_counts_frame(filtered_df, "cvss_band", order=["Critical", "High", "Medium", "Low", "None", "Unknown"]), "cvss_band", "count", "CVSS", cvss_colors)

            st.divider()
            threat_model = metadata.get("threat_model", {})
            surface_list = threat_model.get("surfaces", [])
            if surface_list:
                surface_columns = st.columns(min(3, len(surface_list)))
                for index, surface in enumerate(surface_list):
                    with surface_columns[index % len(surface_columns)]:
                        st.markdown(f"**{surface.get('name', 'Superfície')}**")
                        st.caption(surface.get("description", ""))
                        risks = surface.get("risks", [])
                        st.write(", ".join(risks) if risks else "Nenhum risco direto associado.")
            else:
                st.info("Nenhuma superfície relevante detectada.")

            tm_col_1, tm_col_2 = st.columns(2)
            with tm_col_1:
                st.write("**Dados sensíveis prováveis:** " + (", ".join(threat_model.get("sensitive_data", [])) or "Nenhum"))
            with tm_col_2:
                st.write("**Fronteiras de confiança:** " + (", ".join(threat_model.get("trust_boundaries", [])) or "Nenhuma"))

if active_console_view == "Findings":
    st.markdown('<span id="riscos" class="section-anchor"></span>', unsafe_allow_html=True)
    with st.container():
        st.subheader("Findings")
        if filtered_df.empty:
            st.info("Nenhum finding encontrado para os filtros selecionados.")
        else:
            table_columns = [
                "type",
                "category",
                "risk_level",
                "severity",
                "cvss_score",
                "file",
                "line",
                "owasp",
                "cwe",
                "confidence",
                "validation_status",
                "baseline_status",
                "evidence",
            ]
            st.dataframe(filtered_df[table_columns].style.apply(style_severity, axis=1), width="stretch", hide_index=True)

        with st.expander("Detalhes técnicos", expanded=False):
            if filtered_findings:
                for index, finding in enumerate(filtered_findings, start=1):
                    render_finding_detail(finding, index)
            else:
                st.info("Nenhum finding encontrado para os filtros selecionados.")

if active_console_view == "Exportar":
    st.markdown('<span id="relatorios" class="section-anchor"></span>', unsafe_allow_html=True)
    with st.container():
        st.subheader("Relatórios")
        report_json = dataframe_to_json(filtered_df, metadata)
        report_col_1, report_col_2, report_col_3 = st.columns(3)
        with report_col_1:
            st.download_button("Baixar JSON", data=report_json, file_name="hermes_report.json", mime="application/json", width="stretch")
        with report_col_2:
            csv_data = filtered_df.to_csv(index=False).encode("utf-8") if not filtered_df.empty else "".encode("utf-8")
            st.download_button("Baixar CSV", data=csv_data, file_name="hermes_report.csv", mime="text/csv", width="stretch")
        with report_col_3:
            html_report_path = st.session_state.get("html_report_path")
            if html_report_path and Path(html_report_path).exists():
                html_data = Path(html_report_path).read_text(encoding="utf-8")
                st.download_button("Baixar HTML", data=html_data, file_name="hermes_report.html", mime="text/html", width="stretch")
            else:
                st.info("Relatório HTML disponível após a análise.")
