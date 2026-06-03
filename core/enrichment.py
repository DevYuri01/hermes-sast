import re


FIX_SUGGESTIONS = {
    "Command Injection": "Troque comandos montados por string por subprocess.run([...], shell=False) e valide argumentos por allowlist.",
    "Code Injection": "Remova eval/exec para dados externos. Use parsers seguros ou mapeamentos de funcoes permitidas.",
    "SQL Injection": "Use query parametrizada e evite f-string ou concatenacao para montar SQL.",
    "DOM XSS": "Prefira textContent para texto. Se HTML for necessario, sanitize a entrada antes de renderizar.",
    "SSRF": "Valide URL por allowlist de dominios e bloqueie redes internas antes de fazer chamadas externas.",
    "Path Traversal": "Normalize o caminho e garanta que o arquivo final permanece dentro do diretorio permitido.",
    "Insecure Deserialization": "Evite pickle.loads/yaml.load com dados externos. Use formatos seguros e SafeLoader quando aplicavel.",
    "Hardcoded Secret": "Remova o segredo do repositorio, rotacione a credencial e use variaveis de ambiente ou secret manager.",
    "Insecure LLM Output Handling": "Sanitize a saida do LLM antes de renderizar e nunca execute automaticamente conteudo gerado.",
    "Prompt Injection Risk": "Separe instrucoes internas de input do usuario e aplique validacao antes de chamar o modelo.",
    "Permissive CORS": "Restrinja CORS a origens confiaveis e evite wildcard em rotas autenticadas.",
    "Dependency Without Pinned Version": "Fixe versoes para builds reproduziveis e revise atualizacoes em ambiente controlado.",
    "Suspicious Dependency": "Revise a origem da dependencia e substitua se nao houver necessidade clara.",
}


def rule_id(prefix, vuln_type):
    return prefix + "-" + re.sub(r"[^A-Z0-9]+", "-", vuln_type.upper()).strip("-")


def fix_suggestion_for(vuln_type, fallback=""):
    return FIX_SUGGESTIONS.get(vuln_type, fallback)


def infer_validation(finding):
    evidence = (getattr(finding, "evidence", "") or "").lower()
    source = getattr(finding, "source", "") or ""
    sink = getattr(finding, "sink", "") or ""
    severity = getattr(finding, "severity", "LOW")

    mitigations = ["shell=false", "allowlist", "safe_load", "sanitize", "escape", "bleach", "textcontent"]
    if any(token in evidence for token in mitigations):
        return "needs_review", "Mitigacao aparente encontrada na evidencia; revise se ela cobre todo o fluxo."

    if source and sink and severity in {"CRITICAL", "HIGH"}:
        return "likely_true_positive", f"{severity} porque {source} chega em {sink} sem sanitizacao aparente."

    if getattr(finding, "confidence", "") == "LOW":
        return "needs_review", "LOW porque a regra indica risco estrutural, mas a confirmacao depende de contexto externo."

    if severity in {"CRITICAL", "HIGH"}:
        return "needs_review", f"{severity} por padrao da regra; valide o caminho de dados no codigo."

    return "needs_review", "Achado heuristico; revise contexto, origem dos dados e mitigacoes existentes."


def frontend_source_for(evidence):
    text = (evidence or "").lower()
    if "event.data" in text or "message" in text:
        return "event.data"
    if "location" in text:
        return "browser location"
    if "airesponse" in text or "llmoutput" in text or "gptresponse" in text or "clauderesponse" in text:
        return "LLM output"
    if "input" in text or "queryselector" in text or "form" in text:
        return "browser input"
    return "untrusted frontend data"


def simple_data_flow(source, sink, evidence=""):
    flow = []
    if source:
        flow.append({"stage": "Entrada", "detail": source})
    if evidence:
        flow.append({"stage": "Propagacao", "detail": evidence})
    if sink:
        flow.append({"stage": "Sink", "detail": sink})
    return flow


def mask_secret_evidence(evidence):
    return re.sub(
        r"([A-Za-z0-9_.-]*(?:api[_-]?key|token|jwt|secret|password|bearer|private[_-]?key)[A-Za-z0-9_.-]*\s*[:=]\s*)(['\"]?)[^'\"\s,;]+",
        r"\1\2***MASKED***",
        evidence,
        flags=re.IGNORECASE,
    )
