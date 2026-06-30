import re
from urllib.parse import urlparse


SANITIZER_HINTS = (
    "dompurify.sanitize",
    "sanitizehtml",
    "sanitize_html",
    "sanitize(",
    "escapehtml",
    "escape_html",
    "html.escape",
    "bleach.clean",
    "markupsafe.escape",
)
SAFE_SQL_HINTS = (
    "execute(",
    "executemany(",
)
PLACEHOLDER_SECRET_VALUES = {
    "",
    "changeme",
    "change-me",
    "change_me",
    "example",
    "sample",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "your_token",
    "your-token",
    "xxx",
    "xxxx",
    "dummy",
    "fake",
    "todo",
    "none",
    "null",
}
PLACEHOLDER_SECRET_FRAGMENTS = (
    "<",
    ">",
    "${",
    "your-",
    "your_",
    "replace",
    "example.com",
)
HTTP_URL_PATTERN = re.compile(r"http://[^\s'\"<>]+", re.IGNORECASE)
COOKIE_ASSIGNMENT_PATTERN = re.compile(r"(?:document\.cookie\s*=\s*)?['\"]?\s*([A-Za-z0-9_.-]+)\s*=", re.IGNORECASE)
SENSITIVE_COOKIE_NAME_PATTERN = re.compile(
    r"(session(?:id)?|sess(?:id)?|sid|auth(?:orization)?|token|jwt|refresh|access|remember|bearer)",
    re.IGNORECASE,
)
NON_SENSITIVE_COOKIE_NAME_PATTERN = re.compile(r"(csrf|xsrf)", re.IGNORECASE)
POSTMESSAGE_ORIGIN_HINTS = (
    "event.origin",
    "origin===",
    "origin!==",
    "origin ==",
    "origin !=",
    "allowedorigins",
    "trustedorigins",
    "validateorigin",
    "checkorigin",
    "new url(event.origin",
)


FIX_SUGGESTIONS = {
    "Command Injection": "Substitua comando montado por string por subprocess.run([...], shell=False), valide cada argumento por allowlist e recuse metacaracteres de shell.",
    "Code Injection": "Remova eval/exec para dados externos. Use parsers seguros, estruturas de dados ou mapeamentos explicitos de funcoes permitidas.",
    "SQL Injection": "Troque f-string/concatenacao por query parametrizada. Mantenha valores do usuario fora da string SQL.",
    "DOM XSS": "Use textContent/innerText para texto. Se HTML for indispensavel, sanitize com allowlist antes de chamar innerHTML/document.write/insertAdjacentHTML.",
    "SSRF": "Valide URL por allowlist de dominios e bloqueie redes internas antes de fazer chamadas externas.",
    "Path Traversal": "Normalize o caminho e garanta que o arquivo final permanece dentro do diretorio permitido.",
    "Insecure Deserialization": "Evite pickle.loads/yaml.load com dados externos. Use formatos seguros e SafeLoader quando aplicavel.",
    "Hardcoded Secret": "Remova o segredo do repositorio, rotacione a credencial exposta e passe a ler o valor de variavel de ambiente ou secret manager.",
    "Default Credentials": "Substitua o par padrao por credenciais unicas por ambiente, rotacione qualquer senha exposta e use secret manager ou variavel de ambiente.",
    "Insecure LLM Output Handling": "Trate saida de LLM como dado nao confiavel: sanitize antes de renderizar e nunca execute conteudo gerado automaticamente.",
    "Prompt Injection Risk": "Separe instruções internas do input do usuário, delimite dados não confiáveis e valide a intenção antes de chamar modelo ou ferramenta.",
    "Permissive CORS": "Restrinja CORS a origens confiaveis e evite wildcard em rotas autenticadas.",
    "Dependency Without Pinned Version": "Fixe versoes para builds reproduziveis e revise atualizacoes em ambiente controlado.",
    "Suspicious Dependency": "Revise a origem da dependencia e substitua se nao houver necessidade clara.",
    "Weak Cryptography": "Substitua algoritmos fracos por primitivas modernas. Evite MD5/SHA1/DES/RC4 e prefira bibliotecas revisadas com SHA-256 ou superiores quando hash for necessario.",
    "TLS Verification Disabled": "Remova verify=False ou configuracao equivalente. Corrija certificados e mantenha validacao TLS habilitada.",
    "Insecure Randomness": "Use secrets.token_urlsafe, secrets.randbelow, os.urandom ou CSPRNG equivalente para valores sensiveis.",
    "Insecure Cookie": "Configure cookies com Secure, HttpOnly e SameSite apropriado. Nao armazene tokens sensiveis em cookies criados por JavaScript.",
    "Unrestricted File Upload": "Aplique allowlist de extensao e MIME, limite tamanho, renomeie com secure_filename e armazene fora do webroot.",
    "Excessive Data Exposure": "Retorne apenas campos permitidos por schema/DTO e remova senha, token, segredo e propriedades internas da resposta.",
    "Sensitive Data in URL": "Remova campos sensiveis de parametros de URL; use POST/PUT com HTTPS e corpo de requisicao protegido.",
    "Insecure Sensitive Data Transport": "Direcione o fluxo sensivel exclusivamente para HTTPS e recuse qualquer action ou endpoint HTTP.",
    "Sensitive Data to External Origin": "Valide o destino por allowlist de origem antes de enviar campos sensiveis para endpoints externos.",
    "Insecure Client-Side Storage": "Mova tokens de localStorage/sessionStorage para cookies HttpOnly, Secure e SameSite adequados.",
    "Third-Party Script Without Integrity": "Adicione integrity e crossorigin aos scripts externos, fixe versoes e restrinja os dominios permitidos na CSP.",
    "Exposed Source Map": "Remova source maps publicos da entrega de producao ou restrinja o acesso a eles.",
    "Missing Content Security Policy": "Defina CSP restritiva por diretiva, com nonces/hashes para scripts necessarios.",
    "Weak Content Security Policy": "Remova unsafe-inline e unsafe-eval; use nonces, hashes e Trusted Types quando aplicavel.",
    "Missing HSTS": "Habilite Strict-Transport-Security para manter o navegador em HTTPS apos o primeiro acesso seguro.",
    "Client-Side Open Redirect Risk": "Permita somente destinos conhecidos ou caminhos relativos antes de redirecionar o navegador.",
}

DEFAULT_CONTEXT = {
    "Command Injection": ("user-controlled command input", "OS command execution"),
    "Code Injection": ("untrusted code string", "dynamic code execution"),
    "SQL Injection": ("untrusted query parameter or dynamic SQL expression", "database query execution"),
    "DOM XSS": ("untrusted browser data", "DOM HTML rendering"),
    "Hardcoded Secret": ("hardcoded literal", "repository secret exposure"),
    "Default Credentials": ("configuracao estatica de autenticacao", "validacao de login"),
    "Prompt Injection Risk": ("user-controlled prompt content", "LLM prompt construction"),
    "Insecure LLM Output Handling": ("LLM output", "HTML rendering or sensitive action"),
    "Weak Cryptography": ("cryptographic operation", "weak primitive"),
    "TLS Verification Disabled": ("outbound HTTP client", "TLS verification"),
    "Insecure Randomness": ("predictable RNG", "sensitive token generation"),
    "Insecure Cookie": ("session or token cookie", "browser storage"),
    "Unrestricted File Upload": ("uploaded file", "filesystem or public storage"),
    "Excessive Data Exposure": ("API model object", "JSON response"),
}

HIGH_VALUE_TYPES = set(DEFAULT_CONTEXT)
FLOW_SENSITIVE_TYPES = {
    "Command Injection",
    "Code Injection",
    "SQL Injection",
    "SSRF",
    "Path Traversal",
    "DOM XSS",
    "Insecure LLM Output Handling",
}
GENERIC_FLOW_SOURCES = {
    "untrusted browser data",
    "untrusted frontend data",
    "user-controlled command input",
    "untrusted code string",
    "untrusted query parameter or dynamic sql expression",
}
DIRECT_EVIDENCE_TYPES = {
    "Hardcoded Secret",
    "Default Credentials",
    "Weak Cryptography",
    "TLS Verification Disabled",
    "Insecure Cookie",
    "Unrestricted File Upload",
    "Excessive Data Exposure",
    "Sensitive Data in URL",
    "Insecure Sensitive Data Transport",
    "Sensitive Data to External Origin",
    "Insecure Client-Side Storage",
    "Third-Party Script Without Integrity",
    "Exposed Source Map",
    "Missing Content Security Policy",
    "Weak Content Security Policy",
    "Missing HSTS",
    "Mixed Content",
    "Insecure Form",
    "Insecure Target Blank",
    "Client-Side Open Redirect Risk",
}
INLINE_HEURISTIC_SINKS = {"inline_event", "inline_script"}


def rule_id(prefix, vuln_type):
    return prefix + "-" + re.sub(r"[^A-Z0-9]+", "-", vuln_type.upper()).strip("-")


def fix_suggestion_for(vuln_type, fallback=""):
    return FIX_SUGGESTIONS.get(vuln_type, fallback)


def enrich_finding_context(finding):
    default_source, default_sink = DEFAULT_CONTEXT.get(finding.vuln_type, ("", ""))

    if finding.vuln_type == "Hardcoded Secret":
        finding.source = default_source
        finding.sink = default_sink
    else:
        if not getattr(finding, "source", "") and default_source:
            finding.source = default_source

        if not getattr(finding, "sink", "") and default_sink:
            finding.sink = default_sink

    if not getattr(finding, "fix_suggestion", ""):
        finding.fix_suggestion = fix_suggestion_for(finding.vuln_type, getattr(finding, "recommendation", ""))

    if finding.vuln_type == "Hardcoded Secret":
        finding.evidence = mask_secret_evidence(getattr(finding, "evidence", "") or "")

    if not getattr(finding, "data_flow", None):
        finding.data_flow = simple_data_flow(
            getattr(finding, "source", ""),
            getattr(finding, "sink", ""),
            getattr(finding, "evidence", ""),
        )

    return finding


def calibrate_flow_confidence(confidence, source, sink, data_flow):
    normalized_confidence = (confidence or "MEDIUM").upper()
    if normalized_confidence == "LOW":
        return "LOW"

    normalized_source = (source or "").strip().lower()
    if not normalized_source or not sink or normalized_source in GENERIC_FLOW_SOURCES:
        return "LOW"

    stages = {step.get("stage") for step in (data_flow or [])}
    if {"Entrada", "Sink"}.issubset(stages):
        return "HIGH"
    return "MEDIUM"


def infer_validation(finding):
    evidence = (getattr(finding, "evidence", "") or "").lower()
    source = getattr(finding, "source", "") or ""
    sink = getattr(finding, "sink", "") or ""
    severity = getattr(finding, "severity", "LOW")
    confidence = getattr(finding, "confidence", "")
    vuln_type = getattr(finding, "vuln_type", "")
    data_flow = getattr(finding, "data_flow", []) or []

    mitigations = ["shell=false", "allowlist", "safe_load", "sanitize", "escape", "bleach", "textcontent"]
    if any(token in evidence for token in mitigations):
        return "needs_review", "Mitigacao aparente encontrada na evidencia; revise se ela cobre todo o fluxo."

    if vuln_type in FLOW_SENSITIVE_TYPES:
        if has_specific_flow_path(source, sink, data_flow):
            transformations = sum(1 for step in data_flow if step.get("stage") == "Transformação")
            flow_detail = f" apos {transformations} transformacao(oes)" if transformations else ""
            return (
                "likely_true_positive",
                f"{severity} com {confidence}: origem '{source}' alcanca sink '{sink}'{flow_detail} sem mitigacao aparente na evidencia.",
            )
        if sink in INLINE_HEURISTIC_SINKS:
            return "needs_review", "Script inline encontrado sem prova suficiente de fluxo exploravel ate o sink."
        if confidence == "LOW":
            return "needs_review", "LOW porque existe um sink sensivel, mas o fluxo completo ate ele nao foi comprovado."
        return "needs_review", "Regra sensivel a fluxo sem prova completa de origem especifica, propagacao e sink exploravel."

    if vuln_type in DIRECT_EVIDENCE_TYPES and confidence in {"HIGH", "MEDIUM"}:
        evidence_excerpt = (getattr(finding, "evidence", "") or "").strip()
        if len(evidence_excerpt) > 160:
            evidence_excerpt = evidence_excerpt[:157] + "..."
        detail = f" Evidencia observada: {evidence_excerpt}" if evidence_excerpt else ""
        return (
            "likely_true_positive",
            f"{confidence} porque o Hermes observou um sinal direto de '{vuln_type}' no artefato analisado.{detail}",
        )

    if source and sink and severity in {"CRITICAL", "HIGH"} and confidence in {"HIGH", "MEDIUM"}:
        transformations = sum(1 for step in data_flow if step.get("stage") == "Transformação")
        flow_detail = f" apos {transformations} transformacao(oes)" if transformations else ""
        return (
            "likely_true_positive",
            f"{severity} com {confidence}: origem '{source}' alcanca sink '{sink}'{flow_detail} sem mitigacao aparente na evidencia.",
        )

    if confidence == "LOW":
        return "needs_review", "LOW porque a regra indica risco estrutural, mas a confirmacao depende de contexto externo."

    if severity in {"CRITICAL", "HIGH"}:
        if vuln_type in HIGH_VALUE_TYPES:
            return "needs_review", f"{severity} em regra prioritaria; valide se a evidencia representa fluxo exploravel no codigo."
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
        flow.append({"stage": "Propagação", "detail": evidence})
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


def extract_secret_value(evidence):
    match = re.search(
        r"(?:api[_-]?key|token|jwt|secret|password|bearer|private[_-]?key|aws_access_key_id)"
        r"[A-Za-z0-9_.-]*\s*[:=]\s*(['\"]?)([^'\"\s,;#]+)\1",
        evidence or "",
        flags=re.IGNORECASE,
    )
    return match.group(2).strip() if match else ""


def is_placeholder_secret(evidence, file_path=""):
    value = extract_secret_value(evidence).strip()
    normalized_value = value.lower()
    normalized_file = str(file_path).lower()

    if not value:
        return False
    if normalized_file.endswith(".env.example"):
        return True
    if normalized_value in PLACEHOLDER_SECRET_VALUES:
        return True
    if any(fragment in normalized_value for fragment in PLACEHOLDER_SECRET_FRAGMENTS):
        return True
    if len(value) < 8 and normalized_value.isalpha():
        return True
    return False


def has_sanitizer_hint(text):
    lowered = (text or "").lower()
    return any(hint in lowered for hint in SANITIZER_HINTS)


def has_sanitized_dom_assignment(text):
    return bool(
        re.search(
            r"\b(?:innerHTML|outerHTML|insertAdjacentHTML)\s*=\s*"
            r"(?:dompurify\.sanitize|sanitizehtml|sanitize_html|escapehtml|escape_html|sanitize)\s*\(",
            text or "",
            flags=re.IGNORECASE,
        )
    )


def is_static_html_assignment(text):
    return bool(
        re.search(
            r"\b(innerHTML|outerHTML)\s*=\s*(['\"])(?:(?!<script|onerror=|onload=).)*\2\s*;?\s*$",
            text or "",
            flags=re.IGNORECASE,
        )
    )


def is_static_dom_sink_call(text):
    return bool(
        re.search(
            r"\bdocument\.write\s*\(\s*(['\"])(?:(?!<script|onerror=|onload=).)*\1\s*\)\s*;?(?:\s*</script>\s*)?$",
            text or "",
            flags=re.IGNORECASE,
        )
        or re.search(
            r"\binsertAdjacentHTML\s*\(\s*(['\"])[^'\"]+\1\s*,\s*(['\"])(?:(?!<script|onerror=|onload=).)*\2\s*\)\s*;?(?:\s*</script>\s*)?$",
            text or "",
            flags=re.IGNORECASE,
        )
    )


def is_safe_inline_event(text):
    match = re.search(r"\bon\w+\s*=\s*(['\"])(.*?)\1", text or "", flags=re.IGNORECASE)
    if not match:
        return False

    handler = match.group(2).lower()
    risky_sinks = (
        "innerhtml",
        "outerhtml",
        "insertadjacenthtml",
        "document.write",
        "eval(",
        "function(",
    )
    dynamic_sources = (
        "location.",
        "event.data",
        "urlsearchparams",
        "document.cookie",
        "localstorage",
        "sessionstorage",
        "userinput",
        "user_input",
        "inputvalue",
        "formdata",
        "form_data",
        "airesponse",
        "llmoutput",
        "clauderesponse",
        "gptresponse",
    )
    return not (any(token in handler for token in risky_sinks) and any(token in handler for token in dynamic_sources))


def has_shell_false(text):
    lowered = (text or "").replace(" ", "").lower()
    return "shell=false" in lowered


def has_parameterized_sql_call(text):
    lowered = (text or "").lower()
    if not any(hint in lowered for hint in SAFE_SQL_HINTS):
        return False
    return bool(re.search(r"\.execute(?:many)?\s*\([^,\n]+,\s*[\(\[{]", text or "", flags=re.IGNORECASE))


def extract_http_urls(text):
    return HTTP_URL_PATTERN.findall(text or "")


def is_local_development_url(url):
    try:
        parsed = urlparse(url)
    except ValueError:
        return False

    host = (parsed.hostname or "").lower()
    if not host:
        return False
    if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1"}:
        return True
    if host.endswith(".local"):
        return True
    return False


def extract_cookie_name(text):
    match = COOKIE_ASSIGNMENT_PATTERN.search(text or "")
    if not match:
        return ""
    return match.group(1).strip().lower()


def is_sensitive_cookie_name(name):
    normalized = (name or "").strip().lower()
    if not normalized or NON_SENSITIVE_COOKIE_NAME_PATTERN.search(normalized):
        return False
    return bool(SENSITIVE_COOKIE_NAME_PATTERN.search(normalized))


def is_sensitive_cookie_evidence(text):
    cookie_name = extract_cookie_name(text)
    if cookie_name:
        return is_sensitive_cookie_name(cookie_name)

    lowered = (text or "").lower()
    if NON_SENSITIVE_COOKIE_NAME_PATTERN.search(lowered):
        return False
    return bool(SENSITIVE_COOKIE_NAME_PATTERN.search(lowered))


def has_postmessage_origin_validation(text):
    lowered = re.sub(r"\s+", "", (text or "").lower())
    return any(hint.replace(" ", "") in lowered for hint in POSTMESSAGE_ORIGIN_HINTS)


def should_suppress_finding(vuln_type, evidence, file_path=""):
    if vuln_type == "Hardcoded Secret" and is_placeholder_secret(evidence, file_path):
        return True

    if vuln_type == "Mixed Content":
        http_urls = extract_http_urls(evidence)
        if http_urls and all(is_local_development_url(url) for url in http_urls):
            return True

    if vuln_type == "Insecure Cookie" and not is_sensitive_cookie_evidence(evidence):
        return True

    if vuln_type in {"DOM XSS", "Insecure LLM Output Handling"}:
        if (
            has_sanitized_dom_assignment(evidence)
            or is_static_html_assignment(evidence)
            or is_static_dom_sink_call(evidence)
            or is_safe_inline_event(evidence)
        ):
            return True

    if vuln_type == "SQL Injection" and has_parameterized_sql_call(evidence):
        return True

    return False


def has_specific_flow_path(source, sink, data_flow):
    normalized_source = (source or "").strip().lower()
    if not normalized_source or not sink or normalized_source in GENERIC_FLOW_SOURCES:
        return False

    stages = {step.get("stage") for step in (data_flow or [])}
    return {"Entrada", "Sink"}.issubset(stages)
