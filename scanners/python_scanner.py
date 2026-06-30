import ast
import re
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(PROJECT_ROOT))

from core.enrichment import (
    FLOW_SENSITIVE_TYPES,
    calibrate_flow_confidence,
    fix_suggestion_for,
    infer_validation,
    mask_secret_evidence,
    rule_id,
    should_suppress_finding,
    simple_data_flow,
)
from core.finding import Finding
from core.vulnerability_db import get_vulnerability


AUTH_DECORATORS = {"login_required", "jwt_required", "requires_auth", "auth_required"}
AUTH_HINTS = {"current_user", "authorize", "permission", "owner", "is_authenticated"}
RATE_LIMIT_HINTS = {"limiter.limit", "rate_limit", "ratelimit", "throttle"}
ID_NAMES = {"id", "user_id", "account_id", "document_id", "profile_id"}
LLM_NAMES = {"llm", "openai", "claude", "chatgpt", "completion", "chat", "model"}
SECRET_NAMES = {"api_key", "api-key", "token", "jwt", "secret", "password", "bearer", "private_key", "private-key", "aws_access_key_id"}
SENSITIVE_PROMPT_HINTS = {"system", "developer", "internal", "admin", "secret", "credential", "tool"}
SENSITIVE_RANDOM_TARGETS = {"token", "secret", "password", "passwd", "session", "jwt", "otp", "code", "reset"}
SENSITIVE_RESPONSE_HINTS = {"password", "passwd", "secret", "token", "jwt", "api_key", "private_key"}
AUTH_REQUIRED_ROUTE_HINTS = {"/admin", "/delete", "/update", "/settings", "/upload", "/billing", "/account", "/profile", "/manage"}
RATE_LIMIT_ROUTE_HINTS = {"/login", "/signin", "/reset", "/password", "/otp", "/search", "/upload"}


class HermesPythonAnalyzer(ast.NodeVisitor):

    def __init__(self, file_path, source):
        self.file_path = str(file_path)
        self.source = source
        self.lines = source.splitlines()
        self.findings = []
        self.seen_findings = set()
        self.current_function = "Global"
        self.tainted_variables = set()
        self.taint_sources = {}
        self.taint_flows = {}
        self.llm_variables = set()

    def visit_FunctionDef(self, node):
        previous_function = self.current_function
        self.current_function = node.name

        self.detect_route_risks(node)
        self.generic_visit(node)

        self.current_function = previous_function

    def visit_Assign(self, node):
        target_names = self.extract_target_names(node)

        if self.is_source(node.value) or self.is_tainted_expr(node.value):
            for name in target_names:
                self.tainted_variables.add(name)
                self.record_taint_assignment(name, node.value, node)

        if self.is_llm_call(node.value) or self.expression_has_llm_name(node.value):
            for name in target_names:
                self.llm_variables.add(name)

        if self.has_hardcoded_secret(target_names, node.value):
            self.add_finding(
                "Hardcoded Secret",
                node,
                variable=", ".join(target_names),
                evidence=self.line_text(node),
                confidence="HIGH",
            )

        if self.uses_insecure_random_for_sensitive_value(target_names, node.value):
            self.add_finding(
                "Insecure Randomness",
                node,
                variable=", ".join(target_names),
                evidence=self.line_text(node),
                confidence="MEDIUM",
            )

        if self.looks_like_prompt_name(target_names) and self.expr_uses_taint_or_input(node.value):
            confidence = "HIGH" if self.expr_has_sensitive_instruction(node.value) else "MEDIUM"
            self.add_finding(
                "Prompt Injection Risk",
                node,
                variable=", ".join(target_names),
                evidence=self.line_text(node),
                confidence=confidence,
            )

        if self.looks_like_prompt_name(target_names) and self.expr_has_secret(node.value):
            self.add_finding(
                "Sensitive Information Disclosure in Prompt",
                node,
                variable=", ".join(target_names),
                evidence=self.line_text(node),
                confidence="MEDIUM",
            )

        self.generic_visit(node)

    def visit_Call(self, node):
        self.detect_call_risks(node)
        self.generic_visit(node)

    def detect_call_risks(self, node):
        call_name = self.get_call_name(node)

        if call_name in {"os.system", "subprocess.run", "subprocess.Popen"}:
            tainted_arg = self.first_tainted_arg(node)
            if tainted_arg:
                self.add_finding("Command Injection", node, tainted_arg, self.line_text(node), "HIGH", sink=call_name)
            elif self.any_arg_is_llm(node):
                self.add_finding("Excessive Agency", node, self.first_arg_name(node), self.line_text(node), "LOW")

        elif call_name in {"eval", "exec"}:
            tainted_arg = self.first_tainted_arg(node)
            if tainted_arg:
                self.add_finding("Code Injection", node, tainted_arg, self.line_text(node), "HIGH", sink=call_name)

        elif call_name in {"requests.get", "requests.post", "httpx.get", "urllib.request.urlopen"}:
            if self.has_tls_verification_disabled(node):
                self.add_finding("TLS Verification Disabled", node, "verify", self.line_text(node), "HIGH", sink=call_name)

            tainted_arg = self.first_tainted_arg(node)
            if tainted_arg or self.has_direct_source_arg(node):
                self.add_finding("SSRF", node, tainted_arg or "direct_input", self.line_text(node), "HIGH", sink=call_name)

        elif call_name in {"open", "send_file", "send_from_directory"}:
            tainted_arg = self.first_tainted_arg(node)
            if tainted_arg:
                self.add_finding("Path Traversal", node, tainted_arg, self.line_text(node), "HIGH", sink=call_name)
            elif self.any_arg_is_llm(node):
                self.add_finding("Excessive Agency", node, self.first_arg_name(node), self.line_text(node), "LOW")

        elif call_name in {"pickle.loads", "yaml.load"}:
            self.add_finding(
                "Insecure Deserialization",
                node,
                self.first_arg_name(node),
                self.line_text(node),
                "MEDIUM",
            )

        elif call_name == "app.run" and self.has_debug_true(node):
            self.add_finding("Flask Debug Mode", node, "debug", self.line_text(node), "HIGH")

        elif call_name in {"hashlib.md5", "hashlib.sha1"} or call_name.lower() in {"md5", "sha1"}:
            self.add_finding("Weak Cryptography", node, call_name, self.line_text(node), "HIGH", sink=call_name)

        elif call_name in {"CORS", "flask_cors.CORS", "cross_origin"} and self.has_permissive_cors(node):
            self.add_finding("Permissive CORS", node, "cors", self.line_text(node), "MEDIUM")

        elif call_name.endswith(".execute"):
            self.detect_sql_injection(node)

        elif call_name.endswith(".set_cookie") and self.has_insecure_cookie_options(node):
            self.add_finding("Insecure Cookie", node, "cookie", self.line_text(node), "MEDIUM", sink=call_name)

        elif call_name == "jsonify" and self.exposes_sensitive_object(node):
            self.add_finding("Excessive Data Exposure", node, "response", self.line_text(node), "HIGH", sink=call_name)

        elif self.is_mass_assignment_call(node):
            self.add_finding("Mass Assignment", node, "request", self.line_text(node), "HIGH")

        elif call_name == "render_template_string" and self.any_arg_is_llm(node):
            self.add_finding(
                "Insecure LLM Output Handling",
                node,
                self.first_arg_name(node),
                self.line_text(node),
                "MEDIUM",
            )

        elif self.is_llm_call(node) and self.has_direct_tainted_prompt(node):
            self.add_finding("Prompt Injection Risk", node, "prompt", self.line_text(node), "MEDIUM")


    def detect_sql_injection(self, node):
        if not node.args:
            return

        query = node.args[0]
        if len(node.args) > 1 or any(keyword.arg in {"params", "parameters"} for keyword in node.keywords):
            return

        if isinstance(query, ast.JoinedStr) or isinstance(query, ast.BinOp):
            tainted_name = self.find_tainted_name(query)
            if tainted_name:
                self.add_finding("SQL Injection", node, tainted_name, self.line_text(node), "HIGH", sink=self.get_call_name(node))
            return

        if isinstance(query, ast.Name) and query.id in self.tainted_variables:
            self.add_finding("SQL Injection", node, query.id, self.line_text(node), "MEDIUM", sink=self.get_call_name(node))

    def detect_route_risks(self, node):
        routes = self.extract_routes(node)
        if not routes:
            return

        has_auth = any(self.decorator_has_name(decorator, AUTH_DECORATORS) for decorator in node.decorator_list)
        has_rate_limit = any(self.decorator_has_name(decorator, RATE_LIMIT_HINTS) for decorator in node.decorator_list)
        function_source = "\n".join(self.line_text(child) for child in ast.walk(node))
        has_auth_hint = any(hint in function_source for hint in AUTH_HINTS)
        has_rate_limit_hint = has_rate_limit or any(hint in function_source for hint in RATE_LIMIT_HINTS)
        has_unvalidated_upload = self.has_unvalidated_upload_flow(function_source)

        for route in routes:
            route_lower = route.lower()
            needs_auth = any(word in route_lower for word in AUTH_REQUIRED_ROUTE_HINTS)
            needs_rate_limit = any(word in route_lower for word in RATE_LIMIT_ROUTE_HINTS)
            if needs_auth and not has_auth and not has_auth_hint:
                self.add_finding(
                    "Broken Authentication",
                    node,
                    variable=route,
                    evidence=f"@app.route('{route}') sem auth aparente",
                    confidence="LOW",
                )
            if needs_rate_limit and not has_rate_limit_hint:
                self.add_finding(
                    "Unrestricted Resource Consumption",
                    node,
                    variable=route,
                    evidence=f"Rota sensivel sem rate limit aparente: {route}",
                    confidence="LOW",
                )

            if "/upload" in route_lower and has_unvalidated_upload:
                self.add_finding(
                    "Unrestricted File Upload",
                    node,
                    variable=route,
                    evidence=f"Rota de upload sem validação aparente: {route}",
                    confidence="MEDIUM",
                )

            if self.route_has_object_id(route) and not has_auth_hint:
                self.add_finding(
                    "Broken Object Level Authorization",
                    node,
                    variable=route,
                    evidence=f"Rota com ID sem checagem de autorizacao aparente: {route}",
                    confidence="LOW",
                )

    def add_finding(self, vuln_type, node, variable, evidence, confidence="MEDIUM", sink=""):
        vuln = get_vulnerability(vuln_type)
        line = getattr(node, "lineno", 0)
        evidence = (evidence or "").strip()
        if should_suppress_finding(vuln_type, evidence, self.file_path):
            return
        if vuln_type == "Hardcoded Secret":
            evidence = mask_secret_evidence(evidence)
        key = (vuln_type, line, evidence)

        if key in self.seen_findings:
            return

        self.seen_findings.add(key)
        source = self.taint_sources.get(variable, "")
        data_flow = self.flow_for(variable, sink, evidence)
        if vuln_type in FLOW_SENSITIVE_TYPES:
            confidence = calibrate_flow_confidence(confidence, source, sink, data_flow)
        finding = Finding(
            vuln_type=vuln_type,
            category=vuln["category"],
            severity=vuln["severity"],
            file=self.file_path,
            full_path=self.file_path,
            line=line,
            function=self.current_function,
            variable=variable or "",
            description=vuln["description"],
            owasp=vuln["owasp"],
            cwe=vuln["cwe"],
            evidence=evidence,
            recommendation=vuln["recommendation"],
            confidence=confidence,
            rule_id=rule_id("PY", vuln_type),
            source=source,
            sink=sink,
            data_flow=data_flow,
            fix_suggestion=fix_suggestion_for(vuln_type, vuln["recommendation"]),
        )
        finding.validation_status, finding.confidence_reason = infer_validation(finding)
        self.findings.append(finding)

    def is_source(self, node):
        return bool(self.source_name(node))

    def record_taint_assignment(self, name, value, node):
        source_name = self.source_name(value)
        if source_name:
            self.taint_sources[name] = source_name
            flow = [{"stage": "Entrada", "detail": source_name}]
            if not (isinstance(value, ast.Call) and self.get_call_name(value) == source_name):
                flow.append({"stage": "Transformação", "detail": self.expression_text(value)})
            flow.append({"stage": "Propagação", "detail": self.line_text(node)})
            self.taint_flows[name] = flow
            return

        tainted_name = self.find_tainted_name(value)
        if tainted_name:
            self.taint_sources[name] = self.taint_sources.get(tainted_name, "tainted variable")
            flow = list(self.taint_flows.get(tainted_name, []))
            flow.append({"stage": "Transformação", "detail": self.expression_text(value)})
            flow.append({"stage": "Propagação", "detail": self.line_text(node)})
            self.taint_flows[name] = flow

    def source_name(self, node):
        if isinstance(node, ast.Call):
            call_name = self.get_call_name(node)
            if call_name in {"input", "request.args.get", "request.form.get", "request.json.get", "request.get_json"}:
                return call_name
        for child in ast.iter_child_nodes(node):
            source_name = self.source_name(child)
            if source_name:
                return source_name
        return ""

    def flow_for(self, variable, sink, evidence):
        if variable in self.taint_flows:
            flow = list(self.taint_flows[variable])
            if sink:
                flow.append({"stage": "Sink", "detail": sink})
            return flow
        return simple_data_flow(self.taint_sources.get(variable, ""), sink, evidence)

    def is_tainted_expr(self, node):
        if isinstance(node, ast.Name):
            return node.id in self.tainted_variables

        if self.is_source(node):
            return True

        return any(self.is_tainted_expr(child) for child in ast.iter_child_nodes(node))

    def expr_uses_taint_or_input(self, node):
        return self.is_tainted_expr(node) or self.contains_call_name(node, {"input"})

    def expr_has_secret(self, node):
        text = ast.unparse(node).lower() if hasattr(ast, "unparse") else self.line_text(node).lower()
        return any(secret in text for secret in SECRET_NAMES)

    def has_hardcoded_secret(self, target_names, value):
        if not target_names:
            return False

        target_text = " ".join(target_names).lower()
        target_looks_secret = any(secret in target_text for secret in SECRET_NAMES)
        value_is_string = isinstance(value, ast.Constant) and isinstance(value.value, str) and bool(value.value.strip())

        return target_looks_secret and value_is_string

    def expr_has_sensitive_instruction(self, node):
        text = ast.unparse(node).lower() if hasattr(ast, "unparse") else self.line_text(node).lower()
        return any(hint in text for hint in SENSITIVE_PROMPT_HINTS)

    def first_tainted_arg(self, node):
        for arg in list(node.args) + [keyword.value for keyword in node.keywords]:
            tainted_name = self.find_tainted_name(arg)
            if tainted_name:
                return tainted_name
        return None

    def has_direct_source_arg(self, node):
        return any(self.is_source(arg) for arg in node.args)

    def find_tainted_name(self, node):
        if isinstance(node, ast.Name) and node.id in self.tainted_variables:
            return node.id

        if self.is_source(node):
            return "direct_input"

        for child in ast.iter_child_nodes(node):
            tainted_name = self.find_tainted_name(child)
            if tainted_name:
                return tainted_name
        return None

    def has_direct_tainted_prompt(self, node):
        return self.first_tainted_arg(node) or self.has_direct_source_arg(node)

    def any_arg_is_llm(self, node):
        return any(self.find_llm_name(arg) for arg in node.args)

    def find_llm_name(self, node):
        if isinstance(node, ast.Name):
            lowered = node.id.lower()
            if node.id in self.llm_variables or "llm" in lowered or "ai_" in lowered or "airesponse" in lowered:
                return node.id
        return any(self.find_llm_name(child) for child in ast.iter_child_nodes(node))

    def is_llm_call(self, node):
        if not isinstance(node, ast.Call):
            return False

        call_name = self.get_call_name(node).lower()
        return any(name in call_name for name in LLM_NAMES)

    def expression_has_llm_name(self, node):
        text = ast.unparse(node).lower() if hasattr(ast, "unparse") else ""
        return any(name in text for name in ["airesponse", "llmoutput", "clauderesponse", "gptresponse"])

    def is_mass_assignment_call(self, node):
        call_name = self.get_call_name(node)
        has_request_payload = any(self.node_name_contains(arg, "request.json") or self.node_name_contains(arg, "request.form") for arg in node.args)
        has_kwargs_request = any(keyword.arg is None and self.node_name_contains(keyword.value, "request") for keyword in node.keywords)
        direct_create_update = call_name.endswith(".create") or call_name.endswith(".update") or call_name in {"update"}
        constructor_payload = bool(node.keywords) and has_kwargs_request
        return (direct_create_update and has_request_payload) or constructor_payload

    def contains_call_name(self, node, names):
        for child in ast.walk(node):
            if isinstance(child, ast.Call) and self.get_call_name(child) in names:
                return True
        return False

    def route_has_object_id(self, route):
        route_lower = route.lower()
        return "<id" in route_lower or any(name in route_lower for name in ID_NAMES)

    def extract_routes(self, node):
        routes = []
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Call) and self.get_call_name(decorator).endswith(".route"):
                if decorator.args and isinstance(decorator.args[0], ast.Constant):
                    routes.append(str(decorator.args[0].value))
        return routes

    def decorator_has_name(self, decorator, names):
        return any(name in self.get_node_name(decorator) for name in names)

    def extract_target_names(self, node):
        names = []
        for target in getattr(node, "targets", []):
            names.extend(self.target_names(target))
        return names

    def target_names(self, target):
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, (ast.Tuple, ast.List)):
            names = []
            for item in target.elts:
                names.extend(self.target_names(item))
            return names
        return []

    def looks_like_prompt_name(self, names):
        return any("prompt" in name.lower() or "message" in name.lower() for name in names)

    def has_debug_true(self, node):
        return any(
            keyword.arg == "debug"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in node.keywords
        )

    def has_tls_verification_disabled(self, node):
        for keyword in node.keywords:
            if keyword.arg in {"verify", "ssl"} and isinstance(keyword.value, ast.Constant) and keyword.value.value is False:
                return True
        return False

    def uses_insecure_random_for_sensitive_value(self, target_names, value):
        if not target_names:
            return False

        target_text = " ".join(target_names).lower()
        if not any(name in target_text for name in SENSITIVE_RANDOM_TARGETS):
            return False

        return self.contains_call_name(
            value,
            {
                "random.random",
                "random.randint",
                "random.randrange",
                "random.choice",
                "random.choices",
                "random.getrandbits",
            },
        )

    def has_insecure_cookie_options(self, node):
        cookie_flags = {
            keyword.arg: keyword.value
            for keyword in node.keywords
            if keyword.arg in {"secure", "httponly", "samesite"}
        }
        if not cookie_flags:
            return True

        for flag in ("secure", "httponly"):
            value = cookie_flags.get(flag)
            if value is None or not (isinstance(value, ast.Constant) and value.value is True):
                return True

        samesite = cookie_flags.get("samesite")
        if samesite is None:
            return True
        if isinstance(samesite, ast.Constant) and str(samesite.value).lower() in {"", "none"}:
            return True
        return False

    def exposes_sensitive_object(self, node):
        text = ast.unparse(node).lower() if hasattr(ast, "unparse") else self.line_text(node).lower()
        if "__dict__" in text or "vars(" in text:
            return True
        return any(hint in text for hint in SENSITIVE_RESPONSE_HINTS)

    def has_unvalidated_upload_flow(self, function_source):
        lowered = function_source.lower()
        if "request.files" not in lowered or ".save(" not in lowered:
            return False
        validation_hints = {"secure_filename", "allowed_file", "mimetype", "content_type", "max_content_length"}
        return not any(hint in lowered for hint in validation_hints)

    def has_permissive_cors(self, node):
        if not node.args and not node.keywords:
            return False

        for arg in node.args:
            if isinstance(arg, ast.Constant) and arg.value == "*":
                return True

        for keyword in node.keywords:
            if keyword.arg in {"origins", "origin", "resources"} and self.value_contains_wildcard(keyword.value):
                return True

        return False

    def value_contains_wildcard(self, node):
        if isinstance(node, ast.Constant):
            return node.value == "*"

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self.value_contains_wildcard(item) for item in node.elts)

        if isinstance(node, ast.Dict):
            return any(self.value_contains_wildcard(value) for value in node.values)

        return False

    def first_arg_name(self, node):
        if not node.args:
            return ""
        return self.get_node_name(node.args[0])

    def node_name_contains(self, node, text):
        return text in self.get_node_name(node)

    def get_call_name(self, node):
        if not isinstance(node, ast.Call):
            return ""
        return self.get_node_name(node.func)

    def get_node_name(self, node):
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = self.get_node_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        if isinstance(node, ast.Call):
            return self.get_call_name(node)
        if isinstance(node, ast.Subscript):
            return self.get_node_name(node.value)
        return ""

    def line_text(self, node):
        line_number = getattr(node, "lineno", 0)
        if 1 <= line_number <= len(self.lines):
            return self.lines[line_number - 1].strip()
        return ""

    def expression_text(self, node):
        if hasattr(ast, "unparse"):
            return ast.unparse(node)[:240]
        return self.line_text(node)[:240]

    def rule_id_for(self, vuln_type):
        return "PY-" + re.sub(r"[^A-Z0-9]+", "-", vuln_type.upper()).strip("-")


def scan_python_file(file_path):
    file_path = Path(file_path)
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    scanner = HermesPythonAnalyzer(file_path=file_path, source=source)
    scanner.visit(tree)
    return scanner.findings


def scan_file(file_path, debug=False):
    return scan_python_file(file_path)
