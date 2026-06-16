import json
import importlib
from pathlib import Path
from tempfile import NamedTemporaryFile

import pandas as pd
import plotly.express as px
import streamlit as st

import core.finding
import core.vulnerability_db
import hermes_engine


PROJECT_ROOT = Path(__file__).resolve().parent
LOGO_PATH = PROJECT_ROOT / "assets" / "hermes_logo.png"
SUPPORTED_TYPES = ["py", "html", "htm", "js", "diff", "json", "txt", "env"]
UPLOAD_TYPES = ["py", "html", "htm", "js"]
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
NAVIGATION_OPTIONS = ["Dashboard", "Riscos", "Relatorios", "Sobre"]
SAMPLE_TARGETS = {
    "API vulneravel": PROJECT_ROOT / "samples" / "vulnerable_api.py",
    "Frontend AI": PROJECT_ROOT / "samples" / "vulnerable_frontend_ai.html",
    "LLM app": PROJECT_ROOT / "samples" / "vulnerable_llm_app.py",
    "Pagina HTML": PROJECT_ROOT / "samples" / "vulnerable_page.html",
    "Script JS": PROJECT_ROOT / "samples" / "vulnerable_script.js",
    "Data Flow Python": PROJECT_ROOT / "samples" / "data_flow_vulnerable.py",
    "Threat Model App": PROJECT_ROOT / "samples" / "threat_model_app.py",
    "Diff local": PROJECT_ROOT / "samples" / "sample.diff",
    "Dependencias Python": PROJECT_ROOT / "samples" / "dependency_examples" / "requirements.txt",
    "Dependencias JS": PROJECT_ROOT / "samples" / "dependency_examples" / "package.json",
    "Diretorio samples": PROJECT_ROOT / "samples",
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


def executive_recommendation(df):
    if df.empty:
        return "Nenhum achado foi identificado."
    categories = set(df["category"])
    if "LLM Security" in categories:
        return "Priorize validacao de prompts, tratamento seguro da saida de LLM e restricao de ferramentas de agentes."
    if "API Security" in categories:
        return "Priorize autenticacao, autorizacao por objeto e controle de dados recebidos pela API."
    if "Python Security" in categories:
        return "Priorize sinks criticos como execucao de comandos, SQL dinamico, SSRF e acesso a arquivos."
    return "Priorize os achados graves e revise configuracoes web antes de publicar a aplicacao."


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
    return labels.get(extension, "Tipo nao suportado")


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
    st.session_state["navigation"] = "Dashboard"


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
    if data.empty:
        st.info("Sem dados para este grafico.")
        return

    fig = px.pie(
        data,
        names=names,
        values=values,
        hole=0.58,
        color=names if color_map else None,
        color_discrete_map=color_map,
    )
    fig.update_traces(textposition="inside", textinfo="percent+label", marker_line_width=2, marker_line_color="#ffffff")
    fig.update_layout(
        title=dict(text=title, font=dict(size=16)),
        margin=dict(l=8, r=8, t=52, b=8),
        showlegend=True,
        legend=dict(orientation="h", y=-0.08, x=0),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        height=340,
    )
    st.plotly_chart(fig, use_container_width=True)


def render_finding_detail(finding, index):
    classification = severity_badge(finding.severity)
    file_name = short_file_name(getattr(finding, "file", ""))
    with st.expander(f"{index}. {finding.vuln_type} - {classification} - {file_name}:{finding.line}"):
        st.markdown(
            severity_badge_html(finding.severity)
            + badge(getattr(finding, "category", "General"), "category")
            + badge(f"Confianca: {getattr(finding, 'confidence', 'MEDIUM')}", "confidence"),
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
            st.write(f"**Confianca:** {getattr(finding, 'confidence', 'MEDIUM')}")
            st.write(f"**Validacao:** {getattr(finding, 'validation_status', 'needs_review')}")
            st.write(f"**Regra:** {getattr(finding, 'rule_id', '')}")
            st.write(f"**CVSS Score:** {getattr(finding, 'cvss_score', 0.0)}")
            st.write(f"**CVSS Severity:** {getattr(finding, 'cvss_severity', 'Unknown')}")
            st.write(f"**CVSS Vector:** {getattr(finding, 'cvss_vector', 'N/A')}")
            st.write(f"**CVSS Version:** {getattr(finding, 'cvss_version', 'CVSS v4.0 estimado')}")

        st.markdown("**Evidencia**")
        st.code(getattr(finding, "evidence", "") or "Sem evidencia registrada.", language="text")
        st.write(f"**Descricao:** {getattr(finding, 'description', '')}")
        st.write(f"**Recomendacao:** {getattr(finding, 'recommendation', '')}")
        st.caption("Pontuação CVSS estimada com base em heurística SAST; valide manualmente antes de priorizar correções.")
        fix_suggestion = getattr(finding, "fix_suggestion", "")
        if fix_suggestion:
            st.write(f"**Sugestao pratica:** {fix_suggestion}")
        confidence_reason = getattr(finding, "confidence_reason", "")
        if confidence_reason:
            st.write(f"**Motivo da confianca:** {confidence_reason}")

        data_flow = getattr(finding, "data_flow", []) or []
        if data_flow:
            st.markdown("**Caminho do Risco**")
            for step in data_flow:
                if isinstance(step, dict):
                    st.write(f"- **{step.get('stage', 'Etapa')}:** {step.get('detail', '')}")
                else:
                    st.write(f"- {step}")
            st.write(f"**Impacto:** {getattr(finding, 'description', '')}")


st.set_page_config(page_title="Hermes SAST Dashboard", page_icon="🛡️", layout="wide")

st.markdown(
    """
    <style>
        :root {
            color-scheme: light dark;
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
            --hermes-sidebar-bg: linear-gradient(180deg, #08111f 0%, #111827 58%, #172033 100%);
            --hermes-sidebar-text: #e5e7eb;
            --hermes-sidebar-muted: #93c5fd;
            --hermes-shadow: 0 12px 32px rgba(15, 23, 42, 0.08);
            --hermes-shadow-soft: 0 8px 18px rgba(15, 23, 42, 0.06);
        }

        @media (prefers-color-scheme: dark) {
            :root {
                --hermes-bg: #0b1220;
                --hermes-surface: #111827;
                --hermes-surface-raised: #162033;
                --hermes-surface-muted: #1d293d;
                --hermes-text: #e5e7eb;
                --hermes-heading: #f8fafc;
                --hermes-muted: #a8b3c3;
                --hermes-border: #334155;
                --hermes-accent: #60a5fa;
                --hermes-accent-strong: #93c5fd;
                --hermes-danger: #f87171;
                --hermes-warning: #fb923c;
                --hermes-success: #2dd4bf;
                --hermes-sidebar-bg: linear-gradient(180deg, #020617 0%, #0f172a 58%, #111827 100%);
                --hermes-sidebar-text: #f1f5f9;
                --hermes-sidebar-muted: #93c5fd;
                --hermes-shadow: 0 18px 42px rgba(0, 0, 0, 0.34);
                --hermes-shadow-soft: 0 10px 24px rgba(0, 0, 0, 0.28);
            }
        }

        [data-theme="dark"] {
            --hermes-bg: #0b1220;
            --hermes-surface: #111827;
            --hermes-surface-raised: #162033;
            --hermes-surface-muted: #1d293d;
            --hermes-text: #e5e7eb;
            --hermes-heading: #f8fafc;
            --hermes-muted: #a8b3c3;
            --hermes-border: #334155;
            --hermes-accent: #60a5fa;
            --hermes-accent-strong: #93c5fd;
            --hermes-danger: #f87171;
            --hermes-warning: #fb923c;
            --hermes-success: #2dd4bf;
            --hermes-sidebar-bg: linear-gradient(180deg, #020617 0%, #0f172a 58%, #111827 100%);
            --hermes-sidebar-text: #f1f5f9;
            --hermes-sidebar-muted: #93c5fd;
            --hermes-shadow: 0 18px 42px rgba(0, 0, 0, 0.34);
            --hermes-shadow-soft: 0 10px 24px rgba(0, 0, 0, 0.28);
        }

        .stApp {
            background: var(--hermes-bg);
            color: var(--hermes-text);
        }

        [data-testid="stSidebar"] {
            background: var(--hermes-sidebar-bg);
        }

        [data-testid="stSidebar"] * {
            color: var(--hermes-sidebar-text);
        }

        [data-testid="stSidebar"] label,
        [data-testid="stSidebar"] p,
        [data-testid="stSidebar"] span {
            color: var(--hermes-sidebar-text) !important;
        }

        [data-testid="stSidebar"] div[data-baseweb="select"] > div,
        [data-testid="stSidebar"] div[data-baseweb="input"] > div {
            background: rgba(15, 23, 42, 0.72);
            border-color: rgba(148, 163, 184, 0.45);
        }

        .sidebar-brand {
            padding: 8px 0 20px;
            border-bottom: 1px solid rgba(148, 163, 184, 0.24);
            margin-bottom: 18px;
        }

        .sidebar-brand h1 {
            margin: 0;
            font-size: 28px;
            color: #ffffff;
            letter-spacing: 0;
        }

        .sidebar-brand p {
            margin: 5px 0 0;
            color: var(--hermes-sidebar-muted) !important;
            font-size: 13px;
            text-transform: uppercase;
            font-weight: 700;
        }

        .main-header {
            padding: 26px 30px;
            background: linear-gradient(135deg, var(--hermes-surface-raised) 0%, var(--hermes-surface-muted) 100%);
            border: 1px solid var(--hermes-border);
            border-radius: 8px;
            box-shadow: var(--hermes-shadow);
            margin-bottom: 22px;
        }

        .main-header h1 {
            margin: 0;
            font-size: 34px;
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

        .metric-card {
            min-height: 112px;
            padding: 18px;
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
            font-size: 34px;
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
            border-color: var(--hermes-danger);
            background: var(--hermes-danger);
            color: #ffffff;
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
            padding: 34px;
            background: var(--hermes-surface-raised);
            border: 2px dashed color-mix(in srgb, var(--hermes-accent) 55%, var(--hermes-border));
            border-radius: 8px;
            margin: 12px auto 22px;
            max-width: 860px;
            text-align: center;
            box-shadow: var(--hermes-shadow);
        }

        .upload-panel strong {
            display: block;
            color: var(--hermes-heading);
            font-size: 30px;
            margin-bottom: 10px;
        }

        .upload-panel span {
            color: var(--hermes-muted);
            font-size: 15px;
            line-height: 1.6;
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
            color: var(--hermes-heading);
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

        .top-nav-panel {
            padding: 18px 22px;
            margin: 0 0 14px;
            background: var(--hermes-surface-raised);
            border: 1px solid var(--hermes-border);
            border-left: 5px solid var(--hermes-accent);
            border-radius: 8px;
            box-shadow: var(--hermes-shadow-soft);
        }

        .top-nav-panel strong {
            display: block;
            color: var(--hermes-heading);
            font-size: 18px;
        }

        .top-nav-panel span {
            display: block;
            margin-top: 4px;
            color: var(--hermes-muted);
            font-size: 14px;
        }

        h2, h3 {
            color: var(--hermes-heading);
            letter-spacing: 0;
        }
    </style>
    """,
    unsafe_allow_html=True,
)

with st.sidebar:
    if LOGO_PATH.exists():
        st.image(str(LOGO_PATH), width=180)
    st.markdown(
        """
        <div class="sidebar-brand">
            <h1>Hermes SAST</h1>
            <p>Static Security Scanner</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

if "scan_result" not in st.session_state:
    logo_col_left, logo_col_center, logo_col_right = st.columns([1, 1.2, 1])
    with logo_col_center:
        if LOGO_PATH.exists():
            st.image(str(LOGO_PATH), width=260)

    st.markdown(
        """
        <section class="upload-panel">
            <strong>Analise seu código com o Hermes SAST</strong>
            <span>Envie um arquivo Python, HTML ou JavaScript para identificar riscos de segurança com análise estática.</span>
        </section>
        """,
        unsafe_allow_html=True,
    )

    upload_col_left, upload_col_center, upload_col_right = st.columns([1, 2.2, 1])
    with upload_col_center:
        uploaded_file = st.file_uploader(
            "Envie um arquivo para iniciar",
            type=UPLOAD_TYPES,
            label_visibility="visible",
        )
        upload_scan_mode = st.radio("Modo de análise", ["quick", "deep"], horizontal=True, key="upload_scan_mode")

        if uploaded_file is not None:
            detected_type = detect_file_type(uploaded_file.name)
            file_size = format_file_size(uploaded_file.size)
            meta_cols = st.columns(3)
            with meta_cols[0]:
                st.markdown(f"<div class='upload-meta'><span>Arquivo</span><strong>{uploaded_file.name}</strong></div>", unsafe_allow_html=True)
            with meta_cols[1]:
                st.markdown(f"<div class='upload-meta'><span>Tipo detectado</span><strong>{detected_type}</strong></div>", unsafe_allow_html=True)
            with meta_cols[2]:
                st.markdown(f"<div class='upload-meta'><span>Tamanho</span><strong>{file_size}</strong></div>", unsafe_allow_html=True)

            if st.button("Analisar arquivo", type="primary", width="stretch"):
                selected_path = save_uploaded_file(uploaded_file)
                run_analysis(selected_path, uploaded_file.name, upload_scan_mode, uploaded_file=uploaded_file)
                st.rerun()
        else:
            st.info("Nenhuma análise executada ainda. Envie um arquivo para iniciar.")

    st.markdown(
        """
        <section class="secondary-panel">
            <h3>Ou escolha uma opção de teste</h3>
            <p>Use exemplos vulneráveis do projeto ou analise um diretório local para validar o dashboard.</p>
        </section>
        """,
        unsafe_allow_html=True,
    )

    test_col_1, test_col_2 = st.columns(2)
    with test_col_1:
        st.subheader("Exemplo rapido")
        sample_label = st.selectbox("Escolha um exemplo", list(SAMPLE_TARGETS.keys()))
        sample_mode = st.radio("Modo do exemplo", ["quick", "deep"], horizontal=True, key="sample_scan_mode")
        if st.button("Analisar exemplo", type="primary", width="stretch"):
            selected_path = SAMPLE_TARGETS[sample_label]
            run_analysis(selected_path, f"{sample_label} ({selected_path})", sample_mode)
            st.rerun()

    with test_col_2:
        st.subheader("Diretório local")
        directory_input = st.text_input("Diretório para analisar", value=str(PROJECT_ROOT / "samples"))
        directory_mode = st.radio("Modo do diretório", ["quick", "deep"], horizontal=True, key="directory_scan_mode")
        if st.button("Analisar diretório", type="primary", width="stretch"):
            selected_path = Path(directory_input)
            if not selected_path.is_absolute():
                selected_path = PROJECT_ROOT / selected_path
            if not selected_path.exists():
                st.error(f"Caminho nao encontrado: {selected_path}")
            else:
                run_analysis(selected_path, selected_path, directory_mode)
                st.rerun()

    st.stop()

result = st.session_state["scan_result"]
findings = result["findings"]
metadata = result["metadata"]

target_text = st.session_state.get("scan_target", "Analise concluida")
if st.session_state.get("navigation") not in NAVIGATION_OPTIONS:
    st.session_state["navigation"] = "Dashboard"

st.markdown(
    """
    <section class="top-nav-panel">
        <strong>Navegacao da analise</strong>
        <span>Escolha a area que deseja revisar apos o Hermes finalizar a leitura do codigo.</span>
    </section>
    """,
    unsafe_allow_html=True,
)
navigation = st.radio(
    "Navegacao da analise",
    NAVIGATION_OPTIONS,
    horizontal=True,
    key="navigation",
    label_visibility="collapsed",
)
navigation_headers = {
    "Dashboard": ("Dashboard", "Visao geral dos riscos encontrados na analise estatica"),
    "Riscos": ("Riscos", "Findings filtrados e detalhes tecnicos para revisao"),
    "Relatorios": ("Relatorios", "Exportacao dos resultados em JSON, CSV e HTML"),
    "Sobre": ("Sobre", "Contexto da ferramenta e da analise atual"),
}
page_title, page_description = navigation_headers.get(navigation, navigation_headers["Dashboard"])
st.markdown(
    f"""
    <section class="main-header">
        <h1>{page_title}</h1>
        <p>{page_description}</p>
        <span class="target-pill">Alvo analisado: {target_text}</span>
    </section>
    """,
    unsafe_allow_html=True,
)

if st.button("Nova analise", width="stretch"):
    for key in ["scan_result", "scan_target", "scan_mode", "html_report_path", "analyzed_file"]:
        st.session_state.pop(key, None)
    st.rerun()

st.caption(f"Ultima analise: {st.session_state.get('scan_target', 'Analise concluida')}")
st.caption(f"Modo usado: {metadata.get('scan_mode', st.session_state.get('scan_mode', 'quick'))}")

findings_data = [finding.to_dict() for finding in findings]
df = pd.DataFrame(findings_data)
df = ensure_columns(df)
df = normalize_file_column(df)

if not df.empty:
    df["classification"] = df["severity"].apply(severity_badge)
    df["risk_level"] = df["severity"].apply(visual_risk_level)
    df["cvss_score"] = pd.to_numeric(df["cvss_score"], errors="coerce").fillna(0.0)

total_findings = len(findings)
critical_count = count_severity(findings, "CRITICAL")
high_count = count_severity(findings, "HIGH")
grave_count = critical_count + high_count
medium_count = count_severity(findings, "MEDIUM")
low_count = count_severity(findings, "LOW")
highest_cvss_score, highest_cvss_type = highest_cvss_info(df)

st.divider()

metric_cols = st.columns(6)
with metric_cols[0]:
    metric_card("Total de Riscos", total_findings, "#1e3a8a")
with metric_cols[1]:
    metric_card("Graves", grave_count, "#dc2626")
with metric_cols[2]:
    metric_card("Médios", medium_count, "#f97316")
with metric_cols[3]:
    metric_card("Baixos", low_count, "#0f766e")
with metric_cols[4]:
    metric_card("Arquivos", metadata.get("total_files_scanned", 0), "#2563eb")
with metric_cols[5]:
    metric_card("Maior CVSS", f"{highest_cvss_score:.1f}", "#7f1d1d")

st.markdown("<br>", unsafe_allow_html=True)

st.markdown(
    f"""
    <section class="executive-box">
        <h3>Resumo executivo</h3>
        <div class="executive-grid">
            <div class="executive-item"><span>Total de riscos</span><strong>{total_findings}</strong></div>
            <div class="executive-item"><span>Severidade mais alta</span><strong>{highest_severity(findings)}</strong></div>
            <div class="executive-item"><span>Principais categorias</span><strong>{top_values(df, 'category')}</strong></div>
            <div class="executive-item"><span>Principais tipos</span><strong>{top_values(df, 'type')}</strong></div>
            <div class="executive-item"><span>Maior CVSS estimado</span><strong>{highest_cvss_score:.1f}</strong></div>
            <div class="executive-item"><span>Tipo associado</span><strong>{highest_cvss_type}</strong></div>
        </div>
        <p><strong>Recomendacao geral:</strong> {executive_recommendation(df)}</p>
        <p><strong>CVSS:</strong> Pontuação CVSS estimada com base em heurística SAST.</p>
    </section>
    """,
    unsafe_allow_html=True,
)

introduced_count = metadata.get("introduced_findings_count", 0)
if introduced_count:
    st.subheader("Riscos introduzidos")
    intro_col_1, intro_col_2, intro_col_3 = st.columns(3)
    intro_col_1.metric("Findings novos", introduced_count)
    intro_col_2.metric("Arquivos alterados", len(metadata.get("changed_files", [])))
    intro_col_3.metric("Modo", metadata.get("scan_mode", "deep"))
    changed_files = metadata.get("changed_files", [])
    if changed_files:
        st.write("Arquivos alterados: " + ", ".join(changed_files))

if df.empty:
    st.info("Nenhum finding encontrado.")
    st.stop()

with st.sidebar:
    st.header("Filtros")
    selected_risk_levels = st.multiselect("Gravidade", ["Grave", "Médio", "Baixo"], default=["Grave", "Médio", "Baixo"])
    selected_categories = st.multiselect("Categoria", sorted(df["category"].unique()), default=sorted(df["category"].unique()))
    selected_types = st.multiselect("Tipo de vulnerabilidade", sorted(df["type"].unique()), default=sorted(df["type"].unique()))
    selected_files = st.multiselect("Arquivo", sorted(df["file"].unique()), default=sorted(df["file"].unique()))
    selected_validation = st.multiselect(
        "Confiança/Validação",
        sorted(df["validation_status"].unique()),
        default=sorted(df["validation_status"].unique()),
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
]

filtered_findings = [
    finding
    for finding in findings
    if finding.severity in selected_severities
    and getattr(finding, "category", "General") in selected_categories
    and finding.vuln_type in selected_types
    and short_file_name(finding.file) in selected_files
    and getattr(finding, "validation_status", "needs_review") in selected_validation
]

st.divider()

risk_level_colors = {
    "Grave": "#dc2626",
    "Médio": "#f97316",
    "Baixo": "#0f766e",
}

if navigation == "Dashboard":
    chart_col_1, chart_col_2, chart_col_3, chart_col_4 = st.columns(4)
    risk_level_counts = (
        filtered_df["risk_level"]
        .value_counts()
        .reindex(["Grave", "Médio", "Baixo"])
        .dropna()
        .rename_axis("risk_level")
        .reset_index(name="count")
    )
    category_counts = filtered_df["category"].value_counts().rename_axis("category").reset_index(name="count")
    type_counts = filtered_df["type"].value_counts().head(5).rename_axis("type").reset_index(name="count")
    top_cvss = (
        filtered_df.sort_values("cvss_score", ascending=False)
        .head(5)[["type", "cvss_score"]]
        .copy()
    )

    with chart_col_1:
        render_donut(risk_level_counts, "risk_level", "count", "Riscos por gravidade", risk_level_colors)
    with chart_col_2:
        render_donut(category_counts, "category", "count", "Riscos por categoria")
    with chart_col_3:
        render_donut(type_counts, "type", "count", "Top 5 tipos de vulnerabilidade")
    with chart_col_4:
        if top_cvss.empty:
            st.info("Sem dados de CVSS.")
        else:
            fig = px.bar(
                top_cvss,
                x="cvss_score",
                y="type",
                orientation="h",
                title="Top riscos por CVSS",
                color="cvss_score",
                color_continuous_scale=["#93c5fd", "#f97316", "#dc2626"],
            )
            fig.update_layout(
                height=340,
                margin=dict(l=8, r=8, t=52, b=8),
                yaxis=dict(autorange="reversed"),
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                coloraxis_showscale=False,
            )
            st.plotly_chart(fig, use_container_width=True)

    st.subheader("Threat Modeling")
    threat_model = metadata.get("threat_model", {})
    surface_list = threat_model.get("surfaces", [])
    if surface_list:
        surface_columns = st.columns(min(3, len(surface_list)))
        for index, surface in enumerate(surface_list):
            with surface_columns[index % len(surface_columns)]:
                st.markdown(f"**{surface.get('name', 'Superficie')}**")
                st.caption(surface.get("description", ""))
                risks = surface.get("risks", [])
                st.write(", ".join(risks) if risks else "Nenhum risco direto associado.")
    else:
        st.info("Nenhuma superficie relevante detectada.")

    tm_col_1, tm_col_2 = st.columns(2)
    with tm_col_1:
        st.write("**Dados sensiveis provaveis:** " + (", ".join(threat_model.get("sensitive_data", [])) or "Nenhum"))
    with tm_col_2:
        st.write("**Fronteiras de confianca:** " + (", ".join(threat_model.get("trust_boundaries", [])) or "Nenhuma"))

    with st.expander("Como interpretar"):
        st.write(
            "O Hermes faz analise estatica e heuristica: ele le o codigo local, "
            "procura padroes de risco e nao executa ataques. Priorize riscos "
            "criticos e altos, valide manualmente os achados e use a confianca "
            "como indicativo de certeza da regra."
        )

if navigation == "Riscos":
    st.subheader("Findings")
    if filtered_df.empty:
        st.info("Nenhum finding encontrado para os filtros selecionados.")
    else:
        table_columns = [
            "type",
            "category",
            "risk_level",
            "classification",
            "severity",
            "cvss_score",
            "cvss_severity",
            "cvss_version",
            "file",
            "line",
            "owasp",
            "cwe",
            "confidence",
            "evidence",
        ]
        st.dataframe(filtered_df[table_columns].style.apply(style_severity, axis=1), width="stretch", hide_index=True)

    st.subheader("Detalhes Tecnicos")
    if filtered_findings:
        for index, finding in enumerate(filtered_findings, start=1):
            render_finding_detail(finding, index)
    else:
        st.info("Nenhum finding encontrado para os filtros selecionados.")

if navigation == "Relatorios":
    st.subheader("Relatorios")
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
            st.info("Relatorio HTML disponivel apos a analise.")

if navigation == "Sobre":
    st.subheader("Sobre o Hermes SAST")
    st.info("Hermes SAST e uma ferramenta local e defensiva de analise estatica para apoiar revisoes AppSec.")
    st.write(
        "O Hermes faz analise estatica e heuristica: ele le o codigo local, procura padroes de risco "
        "e nao executa ataques. Priorize riscos criticos e altos, valide manualmente os achados e use "
        "a confianca como indicativo de certeza da regra."
    )
    st.write(f"**Alvo analisado:** {target_text}")
    st.write(f"**Modo usado:** {metadata.get('scan_mode', st.session_state.get('scan_mode', 'quick'))}")
