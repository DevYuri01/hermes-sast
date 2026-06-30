import re
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(PROJECT_ROOT))

from core.enrichment import (
    FLOW_SENSITIVE_TYPES,
    calibrate_flow_confidence,
    fix_suggestion_for,
    frontend_source_for,
    has_postmessage_origin_validation,
    has_sanitizer_hint,
    infer_validation,
    mask_secret_evidence,
    rule_id,
    should_suppress_finding,
    simple_data_flow,
)
from core.finding import Finding
from core.vulnerability_db import get_vulnerability


SECRET_PATTERN = re.compile(r"(api[_-]?key|token|jwt|secret|password|bearer|private[_-]?key|aws_access_key_id)\s*[:=]", re.IGNORECASE)
STORAGE_SECRET_PATTERN = re.compile(
    r"(localStorage|sessionStorage)\.setItem\s*\(\s*['\"]([^'\"]*(token|jwt|session|password)[^'\"]*)['\"]",
    re.IGNORECASE,
)
LLM_OUTPUT_PATTERN = re.compile(r"(aiResponse|llmOutput|claudeResponse|gptResponse)", re.IGNORECASE)
WEAK_CRYPTO_PATTERN = re.compile(r"(CryptoJS\.(MD5|SHA1)|createHash\s*\(\s*['\"](md5|sha1)['\"])", re.IGNORECASE)
SENSITIVE_RANDOM_PATTERN = re.compile(r"(token|secret|password|session|jwt|otp|code).*=.*Math\.random\s*\(", re.IGNORECASE)
JS_ASSIGNMENT_PATTERN = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.+?);?\s*$"
)
JS_IDENTIFIER_PATTERN = re.compile(r"\b[A-Za-z_$][\w$]*\b")


def scan_js_file(file_path):
    file_path = Path(file_path)
    content = file_path.read_text(encoding="utf-8")
    lines = content.splitlines()
    findings = []
    seen = set()
    comment_lines = get_comment_lines(lines)
    variable_traces = {}

    for line_number, line in enumerate(lines, start=1):
        if line_number in comment_lines or is_comment_line(line):
            continue

        stripped = line.strip()
        record_js_assignment(stripped, variable_traces)

        for pattern in ["innerHTML", "outerHTML", "document.write", "insertAdjacentHTML"]:
            if pattern in line:
                expression = extract_sink_expression(line, pattern)
                trace = resolve_js_trace(expression, variable_traces)
                if trace["sanitized"]:
                    continue
                vuln_type = "Insecure LLM Output Handling" if trace["source"] == "LLM output" or LLM_OUTPUT_PATTERN.search(line) else "DOM XSS"
                confidence = "HIGH" if trace["source"] else "LOW"
                add_finding(
                    findings,
                    seen,
                    vuln_type,
                    file_path,
                    line_number,
                    pattern,
                    stripped,
                    confidence,
                    source=trace["source"],
                    sink=pattern,
                    data_flow=flow_to_sink(trace, pattern, stripped),
                )

        if re.search(r"\beval\s*\(", line):
            expression = extract_call_argument(line, "eval")
            trace = resolve_js_trace(expression, variable_traces)
            add_finding(
                findings,
                seen,
                "Code Injection",
                file_path,
                line_number,
                "eval",
                stripped,
                "HIGH" if trace["source"] else "LOW",
                source=trace["source"],
                sink="eval",
                data_flow=flow_to_sink(trace, "eval", stripped),
            )

        if re.search(r"\bFunction\s*\(", line):
            expression = extract_call_argument(line, "Function")
            trace = resolve_js_trace(expression, variable_traces)
            add_finding(
                findings,
                seen,
                "Code Injection",
                file_path,
                line_number,
                "Function",
                stripped,
                "HIGH" if trace["source"] else "LOW",
                source=trace["source"],
                sink="Function",
                data_flow=flow_to_sink(trace, "Function", stripped),
            )

        if re.search(r"\b(setTimeout|setInterval)\s*\(\s*['\"]", line):
            add_finding(findings, seen, "Code Injection", file_path, line_number, "timer_string", stripped, "MEDIUM")

        if WEAK_CRYPTO_PATTERN.search(line):
            add_finding(findings, seen, "Weak Cryptography", file_path, line_number, "weak_crypto", stripped, "HIGH")

        if SENSITIVE_RANDOM_PATTERN.search(line):
            add_finding(findings, seen, "Insecure Randomness", file_path, line_number, "Math.random", stripped, "MEDIUM")

        if "document.cookie" in line and "=" in line and has_insecure_cookie(line):
            add_finding(findings, seen, "Insecure Cookie", file_path, line_number, "document.cookie", stripped, "MEDIUM")

        storage_match = STORAGE_SECRET_PATTERN.search(line)
        if storage_match:
            add_finding(findings, seen, "Hardcoded Secret", file_path, line_number, storage_match.group(2), stripped, "HIGH")

        secret_match = SECRET_PATTERN.search(line)
        if secret_match:
            add_finding(findings, seen, "Hardcoded Secret", file_path, line_number, secret_match.group(1), stripped, "MEDIUM")

        if re.search(r"\b(fetch|axios)\s*\(\s*['\"]http://", line, re.IGNORECASE) or "XMLHttpRequest" in line and "http://" in line:
            add_finding(findings, seen, "Mixed Content", file_path, line_number, "http", stripped, "HIGH")

        if re.search(r"addEventListener\s*\(\s*['\"]message['\"]", line) or re.search(r"\bonmessage\s*=", line):
            if not has_postmessage_origin_validation(content):
                add_finding(findings, seen, "Insecure postMessage", file_path, line_number, "postMessage", stripped, "LOW")

        if re.search(r"prompt\s*=.*\+.*user(Input|Prompt|Message|Text)", line, re.IGNORECASE):
            add_finding(findings, seen, "Prompt Injection Risk", file_path, line_number, "prompt", stripped, "MEDIUM")

        if LLM_OUTPUT_PATTERN.search(line) and re.search(r"(innerHTML|outerHTML|document.write|insertAdjacentHTML)", line):
            add_finding(findings, seen, "Insecure LLM Output Handling", file_path, line_number, "llm_output", stripped, "HIGH")

        if re.search(r"(toolName|functionCall).*(aiResponse|llmOutput|response)", line, re.IGNORECASE):
            add_finding(findings, seen, "Excessive Agency", file_path, line_number, "tool_call", stripped, "LOW")

    return findings


def add_finding(
    findings,
    seen,
    vuln_type,
    file_path,
    line,
    variable,
    evidence,
    confidence,
    source=None,
    sink="",
    data_flow=None,
):
    if should_suppress_finding(vuln_type, evidence, file_path):
        return
    if vuln_type == "Hardcoded Secret":
        evidence = mask_secret_evidence(evidence)
    key = (vuln_type, line, evidence)
    if key in seen:
        return

    seen.add(key)
    vuln = get_vulnerability(vuln_type)
    source = frontend_source_for(evidence) if source is None else source
    sink = sink or variable or vuln_type
    data_flow = data_flow if data_flow is not None else simple_data_flow(source, sink, evidence)
    if vuln_type in FLOW_SENSITIVE_TYPES:
        confidence = calibrate_flow_confidence(confidence, source, sink, data_flow)
    finding = Finding(
        vuln_type=vuln_type,
        category=vuln["category"],
        severity=vuln["severity"],
        file=file_path,
        full_path=str(file_path),
        line=line,
        function="JavaScript",
        variable=variable,
        description=vuln["description"],
        owasp=vuln["owasp"],
        cwe=vuln["cwe"],
        evidence=evidence,
        recommendation=vuln["recommendation"],
        confidence=confidence,
        rule_id=rule_id("JS", vuln_type),
        source=source,
        sink=sink,
        data_flow=data_flow,
        fix_suggestion=fix_suggestion_for(vuln_type, vuln["recommendation"]),
    )
    finding.validation_status, finding.confidence_reason = infer_validation(finding)
    findings.append(
        finding
    )


def record_js_assignment(line, variable_traces):
    match = JS_ASSIGNMENT_PATTERN.match(line)
    if not match:
        return

    variable_name, expression = match.groups()
    trace = resolve_js_trace(expression, variable_traces)
    if not trace["source"]:
        return

    trace["flow"].append({"stage": "Propagação", "detail": compact_expression(line)})
    variable_traces[variable_name] = trace


def resolve_js_trace(expression, variable_traces):
    expression = (expression or "").strip().rstrip(";")
    trace = {
        "source": direct_js_source(expression),
        "flow": [],
        "sanitized": has_sanitizer_hint(expression),
    }

    if trace["source"]:
        trace["flow"].append({"stage": "Entrada", "detail": trace["source"]})

    for identifier in JS_IDENTIFIER_PATTERN.findall(expression):
        prior_trace = variable_traces.get(identifier)
        if not prior_trace:
            continue
        if not trace["source"]:
            trace["source"] = prior_trace["source"]
            trace["flow"] = list(prior_trace["flow"])
        trace["sanitized"] = trace["sanitized"] or prior_trace["sanitized"]
        break

    if trace["source"] and not is_plain_identifier(expression):
        trace["flow"].append({"stage": "Transformação", "detail": compact_expression(expression)})

    return trace


def direct_js_source(expression):
    lowered = (expression or "").lower()
    if re.search(r"\b(?:window\.|document\.)?location(?:\.|\[)", lowered):
        return "browser location"
    if "event.data" in lowered:
        return "event.data"
    if "urlsearchparams" in lowered:
        return "browser URL parameters"
    if re.search(r"\b(?:userinput|user_input|inputvalue|formdata|form_data)\b", lowered):
        return "browser input"
    if LLM_OUTPUT_PATTERN.search(expression or ""):
        return "LLM output"
    return ""


def extract_sink_expression(line, sink):
    if sink in {"innerHTML", "outerHTML"}:
        match = re.search(rf"\.{re.escape(sink)}\s*=\s*(.+?);?\s*$", line)
    elif sink == "document.write":
        match = re.search(r"document\.write\s*\((.*)\)", line)
    else:
        match = re.search(r"insertAdjacentHTML\s*\(\s*[^,]+,\s*(.+?)\)\s*;?\s*$", line)
    if not match:
        return ""
    expression = match.group(1).strip().rstrip(";")
    return re.split(r"(?<!:)//", expression, maxsplit=1)[0].strip()


def extract_call_argument(line, function_name):
    match = re.search(rf"\b{re.escape(function_name)}\s*\(\s*(.+?)\s*\)", line)
    return match.group(1) if match else ""


def flow_to_sink(trace, sink, evidence):
    flow = list(trace["flow"])
    if not flow:
        return simple_data_flow("", sink, evidence)
    flow.append({"stage": "Sink", "detail": sink})
    return flow


def is_plain_identifier(expression):
    return bool(re.fullmatch(r"[A-Za-z_$][\w$]*", expression or ""))


def compact_expression(value):
    return re.sub(r"\s+", " ", value or "").strip()[:240]


def is_comment_line(line):
    stripped = line.strip()
    return stripped.startswith("//") or stripped.startswith("/*") or stripped.endswith("*/")


def get_comment_lines(lines):
    comment_lines = set()
    in_block = False

    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()

        if in_block:
            comment_lines.add(line_number)
            if "*/" in stripped:
                in_block = False
            continue

        if stripped.startswith("/*"):
            comment_lines.add(line_number)
            in_block = "*/" not in stripped
            continue

        if stripped.startswith("//"):
            comment_lines.add(line_number)

    return comment_lines


def has_insecure_cookie(line):
    lowered = line.lower()
    return "secure" not in lowered or "samesite" not in lowered


def rule_id_for(vuln_type):
    return "JS-" + re.sub(r"[^A-Z0-9]+", "-", vuln_type.upper()).strip("-")


def scan_file(file_path, debug=False):
    return scan_js_file(file_path)
