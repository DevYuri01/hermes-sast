import json
import importlib
from pathlib import Path
from tempfile import NamedTemporaryFile

import pandas as pd
import streamlit as st

import core.finding
import core.vulnerability_db
import hermes_engine


PROJECT_ROOT = Path(__file__).resolve().parent
SUPPORTED_TYPES = ["py", "html", "htm", "js", "diff", "json", "txt", "env"]
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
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
        return "Medio"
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
        return badge("MEDIUM - Medio", "medium")
    return badge("LOW - Baixo", "low")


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
    }

    for column, default in defaults.items():
        if column not in df.columns:
            df[column] = default

    return df


st.set_page_config(page_title="Hermes SAST Dashboard", layout="wide")
st.title("Hermes SAST Dashboard")

scan_mode = st.radio("Modo de scan", ["quick", "deep"], horizontal=True)

source_mode = st.radio(
    "Origem da analise",
    ["Exemplo rapido", "Arquivo local", "Diretorio local", "Upload"],
    horizontal=True,
)

selected_path = None
uploaded_file = None
display_target = None

if source_mode == "Exemplo rapido":
    sample_label = st.selectbox("Escolha um exemplo", list(SAMPLE_TARGETS.keys()))
    selected_path = SAMPLE_TARGETS[sample_label]
    display_target = f"{sample_label} ({selected_path})"

elif source_mode == "Arquivo local":
    default_file = PROJECT_ROOT / "test_app.py"
    file_input = st.text_input("Arquivo .py, .html, .htm, .js, .diff, requirements.txt, package.json ou .env", value=str(default_file))
    selected_path = Path(file_input)
    if not selected_path.is_absolute():
        selected_path = PROJECT_ROOT / selected_path
    display_target = selected_path

elif source_mode == "Diretorio local":
    directory_input = st.text_input("Diretorio para analisar", value=str(PROJECT_ROOT / "samples"))
    selected_path = Path(directory_input)
    if not selected_path.is_absolute():
        selected_path = PROJECT_ROOT / selected_path
    display_target = selected_path

else:
    uploaded_file = st.file_uploader("Enviar arquivo", type=SUPPORTED_TYPES)
    if uploaded_file is not None:
        suffix = Path(uploaded_file.name).suffix
        with NamedTemporaryFile(delete=False, suffix=suffix) as temp_file:
            temp_file.write(uploaded_file.getvalue())
            selected_path = Path(temp_file.name)
        display_target = uploaded_file.name

if selected_path is None:
    st.info("Selecione um arquivo, diretorio ou upload para iniciar a analise.")
    st.stop()

if not selected_path.exists():
    st.error(f"Caminho nao encontrado: {selected_path}")
    st.stop()

if selected_path.is_file() and not hermes_engine.is_supported_file(selected_path):
    st.warning("Selecione um arquivo suportado: .py, .html, .htm, .js, .diff, requirements.txt, package.json ou .env")
    st.stop()

st.write(f"Alvo selecionado: `{display_target}`")

if st.button("Analisar", type="primary"):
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

if "scan_result" not in st.session_state:
    st.info("Clique em Analisar para iniciar.")
    st.stop()

result = st.session_state["scan_result"]
findings = result["findings"]
metadata = result["metadata"]

st.caption(f"Ultima analise: {st.session_state.get('scan_target', display_target)}")
st.caption(f"Modo usado: {metadata.get('scan_mode', st.session_state.get('scan_mode', 'quick'))}")

findings_data = [finding.to_dict() for finding in findings]
df = pd.DataFrame(findings_data)
df = ensure_columns(df)

if not df.empty:
    df["classification"] = df["severity"].apply(severity_badge)

total_findings = len(findings)
critical_count = count_severity(findings, "CRITICAL")
high_count = count_severity(findings, "HIGH")
medium_count = count_severity(findings, "MEDIUM")
low_count = count_severity(findings, "LOW")

st.divider()

col_files, col_score, col_total, col_critical, col_high, col_medium, col_low = st.columns(7)
col_files.metric("Arquivos", metadata.get("total_files_scanned", 0))
col_score.metric("Risk Score", metadata.get("risk_score", 0))
col_total.metric("Riscos", total_findings)
col_critical.metric("Criticos", critical_count)
col_high.metric("Altos", high_count)
col_medium.metric("Medios", medium_count)
col_low.metric("Baixos", low_count)

summary_col, export_col = st.columns([3, 1])

with summary_col:
    st.subheader("Resumo Executivo")
    st.write(f"**Total de arquivos analisados:** {metadata.get('total_files_scanned', 0)}")
    st.write(f"**Total de Riscos:** {total_findings}")
    st.write(f"**Validados como provaveis:** {metadata.get('validated_findings_count', 0)}")
    st.write(f"**Introduzidos em diff:** {metadata.get('introduced_findings_count', 0)}")
    st.write(f"**Severidade mais alta:** {highest_severity(findings)}")
    st.write(f"**Principais categorias:** {top_values(df, 'category')}")
    st.write(f"**Principais tipos:** {top_values(df, 'type')}")
    st.write(f"**Recomendacao geral:** {executive_recommendation(df)}")

    with st.expander("Como interpretar"):
        st.write(
            "O Hermes faz analise estatica e heuristica: ele le o codigo local, "
            "procura padroes de risco e nao executa ataques. Priorize riscos "
            "criticos e altos, valide manualmente os achados e use a confianca "
            "como indicativo de certeza da regra."
        )

with export_col:
    st.subheader("Exportar")
    report_json = dataframe_to_json(df, metadata)
    st.download_button("Baixar JSON", data=report_json, file_name="hermes_report.json", mime="application/json", width="stretch")

    csv_data = df.to_csv(index=False).encode("utf-8") if not df.empty else "".encode("utf-8")
    st.download_button("Baixar CSV", data=csv_data, file_name="hermes_report.csv", mime="text/csv", width="stretch")

    html_report_path = st.session_state.get("html_report_path")
    if html_report_path and Path(html_report_path).exists():
        html_data = Path(html_report_path).read_text(encoding="utf-8")
        st.download_button("Baixar HTML", data=html_data, file_name="hermes_report.html", mime="text/html", width="stretch")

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

st.divider()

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
            if risks:
                st.write(", ".join(risks))
            else:
                st.write("Nenhum risco direto associado.")
else:
    st.info("Nenhuma superficie relevante detectada.")

tm_col_1, tm_col_2 = st.columns(2)
with tm_col_1:
    st.write("**Dados sensiveis provaveis:** " + (", ".join(threat_model.get("sensitive_data", [])) or "Nenhum"))
with tm_col_2:
    st.write("**Fronteiras de confianca:** " + (", ".join(threat_model.get("trust_boundaries", [])) or "Nenhuma"))

st.divider()

st.subheader("Visao Geral")
chart_col_1, chart_col_2, chart_col_3 = st.columns(3)
with chart_col_1:
    st.caption("Findings por severidade")
    st.bar_chart(df["severity"].value_counts().rename_axis("severity").reset_index(name="count"), x="severity", y="count")
with chart_col_2:
    st.caption("Findings por categoria")
    st.bar_chart(df["category"].value_counts().rename_axis("category").reset_index(name="count"), x="category", y="count")
with chart_col_3:
    st.caption("Top 5 tipos")
    st.bar_chart(df["type"].value_counts().head(5).rename_axis("type").reset_index(name="count"), x="type", y="count")

with st.sidebar:
    st.header("Filtros")
    selected_severities = st.multiselect("Severidade", SEVERITY_ORDER, default=SEVERITY_ORDER)
    selected_categories = st.multiselect("Categoria", sorted(df["category"].unique()), default=sorted(df["category"].unique()))
    selected_types = st.multiselect("Tipo de vulnerabilidade", sorted(df["type"].unique()), default=sorted(df["type"].unique()))
    selected_files = st.multiselect("Arquivo", sorted(df["file"].unique()), default=sorted(df["file"].unique()))
    selected_validation = st.multiselect(
        "Validacao",
        sorted(df["validation_status"].unique()),
        default=sorted(df["validation_status"].unique()),
    )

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
    and finding.file in selected_files
    and getattr(finding, "validation_status", "needs_review") in selected_validation
]

st.divider()

st.subheader("Findings")
if filtered_df.empty:
    st.info("Nenhum finding encontrado para os filtros selecionados.")
else:
    table_columns = ["type", "category", "classification", "severity", "file", "line", "validation_status", "owasp", "cwe", "confidence", "evidence"]
    st.dataframe(filtered_df[table_columns].style.apply(style_severity, axis=1), width="stretch")

    st.subheader("Detalhes")
    for index, finding in enumerate(filtered_findings, start=1):
        classification = severity_badge(finding.severity)
        with st.expander(f"{index}. {finding.vuln_type} - {classification} - {finding.file}:{finding.line}"):
            st.write(f"**Categoria:** {getattr(finding, 'category', 'General')}")
            st.markdown(
                severity_badge_html(finding.severity)
                + badge(getattr(finding, "category", "General"), "category")
                + badge(f"Confianca: {getattr(finding, 'confidence', 'MEDIUM')}", "confidence"),
                unsafe_allow_html=True,
            )
            st.write(f"**Validacao:** {getattr(finding, 'validation_status', 'needs_review')}")
            st.write(f"**Motivo da confianca:** {getattr(finding, 'confidence_reason', '')}")
            st.write(f"**Descricao:** {getattr(finding, 'description', '')}")
            st.write(f"**Evidencia:** {getattr(finding, 'evidence', '')}")
            st.write(f"**Recomendacao:** {getattr(finding, 'recommendation', '')}")
            st.write(f"**Sugestao pratica:** {getattr(finding, 'fix_suggestion', '')}")
            st.write(f"**OWASP:** {getattr(finding, 'owasp', '')}")
            st.write(f"**CWE:** {getattr(finding, 'cwe', '')}")
            st.write(f"**Confianca:** {getattr(finding, 'confidence', 'MEDIUM')}")
            st.write(f"**Funcao:** {getattr(finding, 'function', '')}")
            st.write(f"**Variavel:** {getattr(finding, 'variable', '')}")
            st.write(f"**Origem:** {getattr(finding, 'source', '')}")
            st.write(f"**Sink:** {getattr(finding, 'sink', '')}")
            data_flow = getattr(finding, "data_flow", []) or []
            if data_flow:
                st.markdown("**Caminho do Risco**")
                for step in data_flow:
                    if isinstance(step, dict):
                        st.write(f"- **{step.get('stage', 'Etapa')}:** {step.get('detail', '')}")
                    else:
                        st.write(f"- {step}")
                st.write(f"**Impacto:** {getattr(finding, 'description', '')}")
