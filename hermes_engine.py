import json
import hashlib
import os
from collections import Counter
from html import escape
from pathlib import Path

from core.dependency_inventory import collect_dependency_inventory
from core.enrichment import enrich_finding_context, infer_validation
from core.finding import Finding
from core.vulnerability_db import VULNERABILITIES
import scanners.config_scanner as config_scanner
import scanners.credential_scanner as credential_scanner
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
DEFAULT_MAX_FILE_SIZE = 2 * 1024 * 1024
CACHE_VERSION = 1
CACHE_ROOT = Path.home() / ".hermes" / "cache"
MANIFEST_PATH_PREVIEW_LIMIT = 200


def scan_file(file_path, scan_mode="quick", baseline_path=None, max_file_size=DEFAULT_MAX_FILE_SIZE):
    file_path = Path(file_path)
    max_file_size = normalize_max_file_size(max_file_size)
    if max_file_size is not None and file_path.stat().st_size > max_file_size:
        result = build_result([], [], scan_mode=scan_mode, baseline_path=baseline_path)
        result["metadata"]["scan_errors"] = [
            {
                "path": str(file_path),
                "error": f"Arquivo excede o limite de tamanho de {max_file_size} bytes.",
            }
        ]
        result["metadata"]["scan_manifest"] = {
            "max_file_size_bytes": max_file_size,
            "skipped_by_reason": {"file_too_large": 1},
        }
        result["metadata"]["dependency_inventory"] = dependency_inventory_metadata(file_path)
        return result
    if file_path.suffix.lower() == ".diff":
        return scan_diff(file_path, scan_mode=scan_mode, baseline_path=baseline_path)

    findings = _scan_file_findings(file_path, scan_mode=scan_mode)
    result = build_result(findings, [file_path], scan_mode=scan_mode, baseline_path=baseline_path)
    result["metadata"]["dependency_inventory"] = dependency_inventory_metadata(file_path)
    return result


def scan_directory(
    directory_path,
    scan_mode="quick",
    baseline_path=None,
    use_cache=True,
    cache_path=None,
    max_file_size=DEFAULT_MAX_FILE_SIZE,
):
    directory_path = Path(directory_path)
    findings = []
    scanned_files = []
    resolved_cache_path = resolve_cache_path(directory_path, cache_path)
    manifest_entries, manifest_metadata = build_scan_manifest(
        directory_path,
        max_file_size=max_file_size,
        excluded_paths={resolved_cache_path},
    )
    cache = load_scan_cache(resolved_cache_path, directory_path, scan_mode) if use_cache else empty_scan_cache(directory_path, scan_mode)
    next_cache_files = {}
    cache_hits = 0
    cache_misses = 0
    scan_errors = []

    for entry in manifest_entries:
        file_path = entry["file_path"]
        relative_path = entry["relative_path"]
        try:
            content_hash = hash_file(file_path)
        except OSError as error:
            scan_errors.append({"path": relative_path, "error": str(error)})
            increment_count(manifest_metadata["skipped_by_reason"], "unreadable")
            continue
        cached_entry = cache["files"].get(relative_path, {}) if use_cache else {}

        if cached_entry.get("sha256") == content_hash:
            file_findings = [finding_from_dict(data) for data in cached_entry.get("findings", [])]
            cache_hits += 1
        else:
            try:
                if file_path.suffix.lower() == ".diff":
                    file_findings, _changed_files = diff_scanner.scan_diff_file(file_path)
                else:
                    file_findings = _scan_file_findings(file_path, scan_mode=scan_mode)
            except (OSError, UnicodeError, ValueError, SyntaxError) as error:
                scan_errors.append({"path": relative_path, "error": str(error)})
                manifest_metadata["skipped_by_reason"]["scan_error"] = (
                    manifest_metadata["skipped_by_reason"].get("scan_error", 0) + 1
                )
                continue
            cache_misses += 1

        scanned_files.append(file_path)
        findings.extend(file_findings)
        if use_cache:
            next_cache_files[relative_path] = {
                "sha256": content_hash,
                "findings": [finding.to_dict() for finding in file_findings],
            }

    cache_write_error = ""
    if use_cache:
        try:
            save_scan_cache(resolved_cache_path, directory_path, scan_mode, next_cache_files)
        except OSError as error:
            cache_write_error = str(error)

    result = build_result(findings, scanned_files, scan_mode=scan_mode, baseline_path=baseline_path)
    result["metadata"]["dependency_inventory"] = dependency_inventory_metadata(directory_path)
    result["metadata"]["scan_manifest"] = manifest_metadata
    result["metadata"]["incremental_cache"] = {
        "enabled": use_cache,
        "path": str(resolved_cache_path) if use_cache else "",
        "hits": cache_hits,
        "misses": cache_misses,
        "reused_files": cache_hits,
        "rescanned_files": cache_misses,
        "write_error": cache_write_error,
    }
    result["metadata"]["scan_errors"] = scan_errors
    return result


def scan_diff(diff_path, scan_mode="deep", baseline_path=None):
    diff_path = Path(diff_path)
    findings, changed_files = diff_scanner.scan_diff_file(diff_path)
    result = build_result(findings, [diff_path], scan_mode=scan_mode, baseline_path=baseline_path)
    result["metadata"]["changed_files"] = changed_files
    result["metadata"]["changed_files_count"] = len(changed_files)
    result["metadata"]["introduced_findings_by_severity"] = dict(
        Counter(finding.severity for finding in findings if finding.introduced_in_diff)
    )
    result["metadata"]["introduced_highest_severity"] = highest_severity(
        [finding for finding in findings if finding.introduced_in_diff]
    )
    return result


def dependency_inventory_metadata(target_path):
    inventory = collect_dependency_inventory(target_path)
    return {
        "summary": inventory["summary"],
        "manifests": inventory["manifests"],
        "errors": inventory["errors"],
    }


def _scan_file_findings(file_path, scan_mode="quick"):
    suffix = file_path.suffix.lower()
    name = file_path.name.lower()

    if suffix == ".py":
        findings = python_scanner.scan_python_file(file_path)

    elif suffix in {".html", ".htm"}:
        findings = html_scanner.scan_html_file(file_path)

    elif suffix == ".js":
        findings = js_scanner.scan_js_file(file_path)

    elif name in SUPPORTED_CONFIG_FILES:
        findings = config_scanner.scan_config_file(file_path)

    else:
        return []

    findings.extend(credential_scanner.scan_credential_file(file_path))
    return findings


def is_supported_file(file_path):
    return file_path.suffix.lower() in SUPPORTED_EXTENSIONS or file_path.name.lower() in SUPPORTED_CONFIG_FILES


def should_ignore(file_path):
    return any(part in IGNORED_DIRS for part in file_path.parts)


def build_scan_manifest(directory_path, max_file_size=DEFAULT_MAX_FILE_SIZE, excluded_paths=None):
    directory_path = Path(directory_path)
    max_file_size = normalize_max_file_size(max_file_size)
    excluded_paths = {Path(path).resolve() for path in (excluded_paths or set())}
    entries = []
    skipped_by_reason = {}
    ignored_directories = []

    for root, directory_names, file_names in os.walk(directory_path):
        ignored_here = sorted(name for name in directory_names if name in IGNORED_DIRS)
        ignored_directories.extend(name for name in ignored_here if name not in ignored_directories)
        directory_names[:] = sorted(name for name in directory_names if name not in IGNORED_DIRS)

        for file_name in sorted(file_names, key=str.lower):
            file_path = Path(root) / file_name
            if file_path.resolve() in excluded_paths:
                increment_count(skipped_by_reason, "cache_file")
                continue

            if not is_supported_file(file_path):
                increment_count(skipped_by_reason, "unsupported_type")
                continue

            try:
                file_size = file_path.stat().st_size
            except OSError:
                increment_count(skipped_by_reason, "unreadable")
                continue

            if max_file_size is not None and file_size > max_file_size:
                increment_count(skipped_by_reason, "file_too_large")
                continue

            entries.append(
                {
                    "file_path": file_path,
                    "relative_path": relative_path_for(file_path, directory_path),
                    "size_bytes": file_size,
                }
            )

    manifest_digest = hashlib.sha256(
        "\n".join(f"{entry['relative_path']}:{entry['size_bytes']}" for entry in entries).encode("utf-8")
    ).hexdigest()
    metadata = {
        "candidate_files": len(entries),
        "candidate_paths": [entry["relative_path"] for entry in entries[:MANIFEST_PATH_PREVIEW_LIMIT]],
        "candidate_paths_truncated": len(entries) > MANIFEST_PATH_PREVIEW_LIMIT,
        "manifest_sha256": manifest_digest,
        "max_file_size_bytes": max_file_size or 0,
        "skipped_by_reason": skipped_by_reason,
        "ignored_directories": sorted(ignored_directories),
    }
    return entries, metadata


def normalize_max_file_size(max_file_size):
    if max_file_size in {None, 0}:
        return None
    return max(int(max_file_size), 1)


def increment_count(counter, key):
    counter[key] = counter.get(key, 0) + 1


def relative_path_for(file_path, directory_path):
    return file_path.relative_to(directory_path).as_posix()


def hash_file(file_path):
    digest = hashlib.sha256()
    with Path(file_path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_cache_path(directory_path, cache_path=None):
    if cache_path:
        return Path(cache_path)

    root_hash = hashlib.sha256(str(Path(directory_path).resolve()).encode("utf-8")).hexdigest()[:20]
    return CACHE_ROOT / f"{root_hash}.json"


def empty_scan_cache(directory_path, scan_mode):
    return {
        "version": CACHE_VERSION,
        "root": str(Path(directory_path).resolve()),
        "scan_mode": scan_mode,
        "files": {},
    }


def load_scan_cache(cache_path, directory_path, scan_mode):
    cache_path = Path(cache_path)
    if not cache_path.exists():
        return empty_scan_cache(directory_path, scan_mode)

    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return empty_scan_cache(directory_path, scan_mode)

    if (
        not isinstance(data, dict)
        or data.get("version") != CACHE_VERSION
        or data.get("root") != str(Path(directory_path).resolve())
        or data.get("scan_mode") != scan_mode
        or not isinstance(data.get("files"), dict)
    ):
        return empty_scan_cache(directory_path, scan_mode)
    return data


def save_scan_cache(cache_path, directory_path, scan_mode, files):
    cache_path = Path(cache_path)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_data = {
        "version": CACHE_VERSION,
        "root": str(Path(directory_path).resolve()),
        "scan_mode": scan_mode,
        "files": files,
    }
    temporary_path = cache_path.with_suffix(cache_path.suffix + ".tmp")
    temporary_path.write_text(json.dumps(cache_data, ensure_ascii=False), encoding="utf-8")
    temporary_path.replace(cache_path)


def finding_from_dict(data):
    return Finding(
        vuln_type=data.get("type", ""),
        severity=data.get("severity", "LOW"),
        file=data.get("file", ""),
        full_path=data.get("full_path", data.get("file", "")),
        line=data.get("line", 0),
        function=data.get("function", "Global"),
        variable=data.get("variable", ""),
        description=data.get("description", ""),
        owasp=data.get("owasp", ""),
        cwe=data.get("cwe", ""),
        evidence=data.get("evidence", ""),
        category=data.get("category", "General"),
        recommendation=data.get("recommendation", ""),
        confidence=data.get("confidence", "MEDIUM"),
        rule_id=data.get("rule_id", ""),
        source=data.get("source", ""),
        sink=data.get("sink", ""),
        data_flow=data.get("data_flow", []),
        validation_status=data.get("validation_status", "needs_review"),
        confidence_reason=data.get("confidence_reason", ""),
        fix_suggestion=data.get("fix_suggestion", ""),
        introduced_in_diff=data.get("introduced_in_diff", False),
        cvss_score=data.get("cvss_score"),
        cvss_severity=data.get("cvss_severity", ""),
        cvss_vector=data.get("cvss_vector", ""),
        cvss_version=data.get("cvss_version", ""),
        fingerprint=data.get("fingerprint", ""),
        baseline_status=data.get("baseline_status", "new"),
    )


def build_result(findings, scanned_files, scan_mode="quick", baseline_path=None):
    findings = deduplicate_findings(findings)
    enrich_findings(findings)
    apply_baseline(findings, baseline_path)
    category_counts = Counter(finding.category for finding in findings)
    severity_counts = Counter(finding.severity for finding in findings)
    type_counts = Counter(finding.vuln_type for finding in findings)
    validation_counts = Counter(finding.validation_status for finding in findings)
    confidence_counts = Counter(finding.confidence for finding in findings)
    baseline_counts = Counter(finding.baseline_status for finding in findings)
    new_findings = [finding for finding in findings if finding.baseline_status == "new"]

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
        "owasp_coverage": build_owasp_coverage(findings),
        "scan_mode": scan_mode,
        "validated_findings_count": sum(1 for finding in findings if finding.validation_status == "likely_true_positive"),
        "introduced_findings_count": sum(1 for finding in findings if finding.introduced_in_diff),
        "validation_by_status": dict(validation_counts),
        "confidence_by_level": dict(confidence_counts),
        "precision_summary": {
            "likely_true_positive": validation_counts.get("likely_true_positive", 0),
            "needs_review": validation_counts.get("needs_review", 0),
            "high_confidence": confidence_counts.get("HIGH", 0),
            "low_confidence": confidence_counts.get("LOW", 0),
        },
        "baseline_path": str(baseline_path) if baseline_path else "",
        "baseline_by_status": dict(baseline_counts),
        "new_findings_count": len(new_findings),
        "new_risk_score": calculate_risk_score(new_findings),
        "project_score": calculate_project_score(findings),
    }

    return {
        "findings": findings,
        "metadata": metadata,
    }


def enrich_findings(findings):
    for finding in findings:
        enrich_finding_context(finding)
        finding.validation_status, finding.confidence_reason = infer_validation(finding)
        finding.fingerprint = finding_fingerprint(finding)


def finding_fingerprint(finding):
    raw = "|".join(
        [
            str(finding.rule_id or finding.vuln_type),
            str(finding.file),
            str(finding.line),
            str(finding.sink),
            str(finding.evidence),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def load_baseline_fingerprints(baseline_path):
    if not baseline_path:
        return set()

    path = Path(baseline_path)
    if not path.exists():
        return set()

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return set()

    if isinstance(data, dict):
        items = data.get("findings", data.get("fingerprints", []))
    else:
        items = data

    fingerprints = set()
    for item in items:
        if isinstance(item, str):
            fingerprints.add(item)
        elif isinstance(item, dict) and item.get("fingerprint"):
            fingerprints.add(str(item["fingerprint"]))
    return fingerprints


def apply_baseline(findings, baseline_path):
    baseline = load_baseline_fingerprints(baseline_path)
    for finding in findings:
        finding.baseline_status = "known" if finding.fingerprint in baseline else "new"


def calculate_project_score(findings):
    if not findings:
        return 100

    penalty = min(calculate_risk_score(findings), 100)
    likely_true_positive_bonus = sum(1 for finding in findings if finding.validation_status == "likely_true_positive")
    penalty = min(100, penalty + likely_true_positive_bonus)
    return max(0, 100 - penalty)


def deduplicate_findings(findings):
    unique_findings = []
    index_by_key = {}

    for finding in findings:
        key = semantic_dedup_key(finding)
        existing_index = index_by_key.get(key)
        if existing_index is None:
            index_by_key[key] = len(unique_findings)
            unique_findings.append(finding)
            continue

        unique_findings[existing_index] = merge_finding_pair(unique_findings[existing_index], finding)

    return unique_findings


def semantic_dedup_key(finding):
    path = str(getattr(finding, "full_path", "") or getattr(finding, "file", ""))
    vuln_type = str(getattr(finding, "vuln_type", ""))
    line = int(getattr(finding, "line", 0) or 0)
    sink = str(getattr(finding, "sink", "") or getattr(finding, "variable", "") or "").lower()
    normalized_evidence = normalize_evidence(getattr(finding, "evidence", ""))

    broad_line_types = {
        "Hardcoded Secret",
        "Default Credentials",
        "Mixed Content",
        "Insecure Form",
        "Insecure Target Blank",
        "Missing Content Security Policy",
        "Weak Content Security Policy",
        "Missing HSTS",
        "Insecure Cookie",
        "Third-Party Script Without Integrity",
        "Exposed Source Map",
        "Sensitive Data in URL",
        "Sensitive Data to External Origin",
        "Insecure Sensitive Data Transport",
    }
    if vuln_type in broad_line_types:
        return (vuln_type, path, line)

    flow_types = {
        "Command Injection",
        "Code Injection",
        "SQL Injection",
        "SSRF",
        "Path Traversal",
        "DOM XSS",
        "Insecure LLM Output Handling",
        "Client-Side Open Redirect Risk",
    }
    if vuln_type in flow_types:
        return (vuln_type, path, line, sink)

    return (vuln_type, path, line, normalized_evidence)


def normalize_evidence(evidence):
    return " ".join(str(evidence or "").split()).strip().lower()


def merge_finding_pair(primary, secondary):
    winner = primary if finding_quality(primary) >= finding_quality(secondary) else secondary
    loser = secondary if winner is primary else primary

    if not getattr(winner, "source", "") and getattr(loser, "source", ""):
        winner.source = loser.source
    if not getattr(winner, "sink", "") and getattr(loser, "sink", ""):
        winner.sink = loser.sink
    if len(getattr(winner, "data_flow", []) or []) < len(getattr(loser, "data_flow", []) or []):
        winner.data_flow = list(loser.data_flow)
    if len(str(getattr(winner, "evidence", "") or "")) < len(str(getattr(loser, "evidence", "") or "")):
        winner.evidence = loser.evidence
    if not getattr(winner, "fix_suggestion", "") and getattr(loser, "fix_suggestion", ""):
        winner.fix_suggestion = loser.fix_suggestion
    return winner


def finding_quality(finding):
    confidence_rank = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
    validation_rank = {"likely_true_positive": 2, "needs_review": 1}
    return (
        confidence_rank.get(getattr(finding, "confidence", ""), 0),
        validation_rank.get(getattr(finding, "validation_status", ""), 0),
        len(getattr(finding, "data_flow", []) or []),
        len(str(getattr(finding, "evidence", "") or "")),
    )


def calculate_risk_score(findings):
    return sum(SEVERITY_SCORE.get(finding.severity, 0) for finding in findings)


def build_owasp_coverage(findings):
    coverage_by_key = {}

    for vuln_type, vuln in VULNERABILITIES.items():
        owasp_key = vuln["owasp"]
        coverage_by_key.setdefault(
            owasp_key,
            {
                "owasp": owasp_key,
                "family": owasp_family(owasp_key),
                "status": "Coberto sem achados",
                "findings_count": 0,
                "max_severity": "NONE",
                "rules": [],
                "detected_rules": [],
                "categories": [],
                "cwes": [],
            },
        )
        entry = coverage_by_key[owasp_key]
        entry["rules"].append(vuln_type)
        add_unique(entry["categories"], vuln["category"])
        add_unique(entry["cwes"], vuln["cwe"])

    severity_rank = {severity: index for index, severity in enumerate(reversed(SEVERITY_ORDER), start=1)}
    detected_rule_names = set()

    for finding in findings:
        entry = coverage_by_key.get(finding.owasp)
        if not entry:
            continue

        entry["findings_count"] += 1
        entry["status"] = "Achado detectado"
        add_unique(entry["detected_rules"], finding.vuln_type)
        detected_rule_names.add(finding.vuln_type)

        current_rank = severity_rank.get(entry["max_severity"], 0)
        finding_rank = severity_rank.get(finding.severity, 0)
        if finding_rank > current_rank:
            entry["max_severity"] = finding.severity

    rows = sorted(coverage_by_key.values(), key=lambda item: (item["family"], item["owasp"]))
    detected_controls = sum(1 for row in rows if row["findings_count"] > 0)

    return {
        "summary": {
            "covered_controls": len(rows),
            "detected_controls": detected_controls,
            "covered_rules": len(VULNERABILITIES),
            "detected_rules": len(detected_rule_names),
        },
        "rows": rows,
    }


def owasp_family(owasp_key):
    if owasp_key.startswith("API"):
        return "OWASP API Security Top 10 2023"
    if owasp_key.startswith("LLM"):
        return "OWASP GenAI/LLM Top 10 2025"
    return "OWASP Top 10 Web 2025"


def add_unique(items, value):
    if value and value not in items:
        items.append(value)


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
            add_surface(surfaces, "Python backend", "Código Python analisado estaticamente.")
        elif suffix in {".html", ".htm"}:
            add_surface(surfaces, "Browser DOM", "Página HTML com formulários, scripts ou recursos externos.")
        elif suffix == ".js":
            add_surface(surfaces, "Frontend JavaScript", "Script client-side com manipulação de DOM, storage ou chamadas HTTP.")
        elif suffix == ".diff":
            add_surface(surfaces, "Diff local", "Linhas adicionadas em alteração local.")
        elif name in SUPPORTED_CONFIG_FILES:
            add_surface(surfaces, "Configuration", "Manifestos de dependências ou arquivos de ambiente.")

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
            add_surface_risk(surfaces, "Command execution", "Chamadas que podem executar comando ou código dinâmico.", vuln_type)
            trust_boundaries.add("user input")
        elif vuln_type == "SSRF":
            add_surface_risk(surfaces, "External HTTP", "Chamadas HTTP feitas pelo backend.", vuln_type)
            trust_boundaries.add("external HTTP")
        elif vuln_type == "Path Traversal":
            add_surface_risk(surfaces, "Filesystem", "Operacoes de leitura/escrita em arquivos.", vuln_type)
            trust_boundaries.add("filesystem")
        else:
            add_surface_risk(surfaces, "Python backend", "Código Python analisado estaticamente.", vuln_type)
    elif category == "Web Security":
        add_surface_risk(surfaces, "Browser DOM", "Entrada do navegador, formulários e renderização client-side.", vuln_type)
        trust_boundaries.add("browser DOM")
        if vuln_type in {"Insecure Form", "CSRF Risk"}:
            sensitive_data.add("passwords")
    elif category == "LLM Security":
        add_surface_risk(surfaces, "LLM input/output", "Prompts, respostas de modelo e uso de ferramentas.", vuln_type)
        trust_boundaries.add("LLM input/output")
        sensitive_data.add("prompts")
    elif category == "Secrets":
        add_surface_risk(surfaces, "Secrets", "Credenciais e tokens presentes em código ou configuração.", vuln_type)
        sensitive_data.add("tokens/API keys")
    elif category == "Cryptography":
        add_surface_risk(surfaces, "Cryptography", "Uso de TLS, hashing, tokens e geração de valores sensíveis.", vuln_type)
        trust_boundaries.add("crypto boundary")
    elif category == "Dependency Hygiene":
        add_surface_risk(surfaces, "Dependencies", "Manifestos locais de dependências.", vuln_type)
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
    coverage = metadata.get("owasp_coverage", {})
    coverage_summary = coverage.get("summary", {})
    coverage_rows = coverage.get("rows", [])
    coverage_table_rows = "\n".join(
        "<tr>"
        f"<td>{escape(row.get('family', ''))}</td>"
        f"<td>{escape(row.get('owasp', ''))}</td>"
        f"<td>{escape(row.get('status', ''))}</td>"
        f"<td>{row.get('findings_count', 0)}</td>"
        f"<td>{escape(row.get('max_severity', 'NONE'))}</td>"
        f"<td>{escape(', '.join(row.get('rules', [])))}</td>"
        "</tr>"
        for row in coverage_rows
    ) or '<tr><td colspan="6">Sem dados de cobertura OWASP.</td></tr>'
    surface_cards = "\n".join(
        "<article>"
        f"<strong>{escape(surface.get('name', 'Superficie'))}</strong>"
        f"<span>{escape(surface.get('description', ''))}</span>"
        f"<small>{escape(', '.join(surface.get('risks', [])) or 'Sem riscos associados')}</small>"
        "</article>"
        for surface in surfaces
    ) or "<article><strong>Nenhuma superficie</strong><span>Nao foram detectadas superficies relevantes.</span><small>Sem riscos associados</small></article>"
    url_audit = metadata.get("url_audit", {})
    surface_inventory = url_audit.get("surface_inventory", {})
    surface_counts = surface_inventory.get("counts", {})
    surface_signal_rows = "\n".join(
        "<tr>"
        f"<td>{escape(signal.get('severity', 'info'))}</td>"
        f"<td>{escape(signal.get('title', ''))}</td>"
        f"<td>{escape(signal.get('detail', ''))}</td>"
        "</tr>"
        for signal in surface_inventory.get("exposure_signals", [])
    ) or '<tr><td colspan="3">Sem sinais adicionais.</td></tr>'
    surface_route_rows = "\n".join(
        "<tr>"
        f"<td>{escape(route.get('category', 'route'))}</td>"
        f"<td>{escape(route.get('url', ''))}</td>"
        f"<td>{escape(', '.join(route.get('sources', [])))}</td>"
        "</tr>"
        for route in surface_inventory.get("routes", [])[:20]
    ) or '<tr><td colspan="3">Sem rotas adicionais observadas.</td></tr>'
    passive_resource_rows = "\n".join(
        "<tr>"
        f"<td>{escape(resource.get('kind', ''))}</td>"
        f"<td>{escape(resource.get('url', ''))}</td>"
        f"<td>{resource.get('status', 0)}</td>"
        f"<td>{resource.get('routes_discovered', 0)}</td>"
        "</tr>"
        for resource in surface_inventory.get("passive_resources", [])
    ) or '<tr><td colspan="4">Sem artefatos passivos adicionais.</td></tr>'
    surface_fingerprint_items = "\n".join(
        f"<li>{escape(item)}</li>" for item in surface_inventory.get("technology_fingerprints", [])
    ) or "<li>Nenhum fingerprint conservador identificado.</li>"
    surface_hosts = escape(", ".join(surface_inventory.get("subdomains", [])) or "Nenhum")
    surface_origins = escape(", ".join(surface_inventory.get("external_origins", [])) or "Nenhuma")
    url_surface_section = ""
    if surface_inventory:
        url_surface_section = f"""
        <section class="panel">
            <h2>Attack Surface Passiva</h2>
            <div class="coverage-grid">
                <div class="coverage-stat"><span>Score</span><strong>{surface_inventory.get("attack_surface_score", 0)}</strong></div>
                <div class="coverage-stat"><span>Postura</span><strong>{escape(surface_inventory.get("attack_surface_posture", "N/A"))}</strong></div>
                <div class="coverage-stat"><span>Hosts relacionados</span><strong>{surface_counts.get("related_hosts", 0)}</strong></div>
                <div class="coverage-stat"><span>Rotas observadas</span><strong>{surface_counts.get("routes", 0)}</strong></div>
            </div>
            <div class="facts">
                <div class="fact"><span>Origem principal</span><strong>{escape(surface_inventory.get("primary_origin", ""))}</strong></div>
                <div class="fact"><span>URL final</span><strong>{escape(url_audit.get("final_url", ""))}</strong></div>
                <div class="fact"><span>Subdominios/hosts</span><strong>{surface_hosts}</strong></div>
                <div class="fact"><span>Origens externas</span><strong>{surface_origins}</strong></div>
            </div>
            <div class="executive-grid" style="margin-top: 14px;">
                <div>
                    <h3>Sinais passivos</h3>
                    <div class="table-wrap">
                        <table>
                            <thead><tr><th>Severidade</th><th>Sinal</th><th>Detalhe</th></tr></thead>
                            <tbody>{surface_signal_rows}</tbody>
                        </table>
                    </div>
                </div>
                <div>
                    <h3>Fingerprint</h3>
                    <ul>{surface_fingerprint_items}</ul>
                </div>
            </div>
            <div class="executive-grid" style="margin-top: 14px;">
                <div>
                    <h3>Rotas observadas</h3>
                    <div class="table-wrap">
                        <table>
                            <thead><tr><th>Categoria</th><th>URL</th><th>Fontes</th></tr></thead>
                            <tbody>{surface_route_rows}</tbody>
                        </table>
                    </div>
                </div>
                <div>
                    <h3>Artefatos passivos</h3>
                    <div class="table-wrap">
                        <table>
                            <thead><tr><th>Tipo</th><th>URL</th><th>Status</th><th>Rotas</th></tr></thead>
                            <tbody>{passive_resource_rows}</tbody>
                        </table>
                    </div>
                </div>
            </div>
        </section>
        """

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

        .coverage-grid {{
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 10px;
            margin-bottom: 14px;
        }}

        .coverage-stat {{
            padding: 12px;
            border: 1px solid var(--line);
            border-radius: 8px;
            background: var(--panel-soft);
        }}

        .coverage-stat span {{
            display: block;
            color: var(--muted);
            font-size: 11px;
            font-weight: 800;
            text-transform: uppercase;
        }}

        .coverage-stat strong {{
            display: block;
            margin-top: 4px;
            font-size: 22px;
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
            .summary, .executive-grid, .toolbar, .surfaces, .coverage-grid {{
                grid-template-columns: 1fr 1fr;
            }}
        }}

        @media (max-width: 640px) {{
            main {{ width: min(100% - 20px, 1180px); }}
            .summary, .executive-grid, .facts, .toolbar, .surfaces, .detail, .coverage-grid {{
                grid-template-columns: 1fr;
            }}
            header {{ padding-inline: 18px; }}
        }}
    </style>
</head>
<body>
    <header>
        <p class="eyebrow">Hermes SAST</p>
        <h1>Relatório de segurança</h1>
        <p>Análise estática defensiva para código autorizado, com priorização por severidade, contexto técnico e filtros locais no próprio arquivo.</p>
    </header>

    <main>
        <section class="summary" aria-label="Métricas principais">
            <div class="metric"><span>Arquivos</span><strong>{metadata.get("total_files_scanned", 0)}</strong><small>Total analisado</small></div>
            <div class="metric"><span>Findings</span><strong id="visible-count">{len(findings)}</strong><small>Visíveis após filtros</small></div>
            <div class="metric"><span>Risk score</span><strong>{metadata.get("risk_score", 0)}</strong><small>Pontuação heurística</small></div>
            <div class="metric"><span>Score projeto</span><strong>{metadata.get("project_score", 100)}</strong><small>100 = sem risco detectado</small></div>
        </section>

        <section class="executive-grid">
            <div class="panel">
                <h2>Resumo executivo</h2>
                <div class="facts">
                    <div class="fact"><span>Modo</span><strong>{escape(str(metadata.get("scan_mode", "quick")))}</strong></div>
                    <div class="fact"><span>Validados</span><strong>{metadata.get("validated_findings_count", 0)}</strong></div>
                    <div class="fact"><span>Novos</span><strong>{metadata.get("new_findings_count", len(findings))}</strong></div>
                    <div class="fact"><span>Score novo</span><strong>{metadata.get("new_risk_score", metadata.get("risk_score", 0))}</strong></div>
                    <div class="fact"><span>Categorias principais</span><strong>{format_list(metadata.get("top_categories", []), "Nenhuma")}</strong></div>
                    <div class="fact"><span>Tipos principais</span><strong>{format_list(metadata.get("top_vulnerability_types", []), "Nenhum")}</strong></div>
                </div>
            </div>
            <div class="panel">
                <h2>Distribuição</h2>
                <div class="severity-stack">{severity_cards}</div>
            </div>
        </section>

        <section class="panel">
            <h2>Cobertura OWASP</h2>
            <div class="coverage-grid">
                <div class="coverage-stat"><span>Controles mapeados</span><strong>{coverage_summary.get("covered_controls", 0)}</strong></div>
                <div class="coverage-stat"><span>Controles com achado</span><strong>{coverage_summary.get("detected_controls", 0)}</strong></div>
                <div class="coverage-stat"><span>Regras implementadas</span><strong>{coverage_summary.get("covered_rules", 0)}</strong></div>
                <div class="coverage-stat"><span>Regras acionadas</span><strong>{coverage_summary.get("detected_rules", 0)}</strong></div>
            </div>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Família</th>
                            <th>OWASP</th>
                            <th>Status</th>
                            <th>Achados</th>
                            <th>Maior severidade</th>
                            <th>Regras Hermes</th>
                        </tr>
                    </thead>
                    <tbody>{coverage_table_rows}</tbody>
                </table>
            </div>
        </section>

        {url_surface_section}

        <section class="panel">
            <h2>Findings</h2>
            <div class="toolbar">
                <input id="search" type="search" placeholder="Buscar por arquivo, tipo, evidência ou sugestão">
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
                            <th>Validação</th>
                            <th>Baseline</th>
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
            <h2>Modelo de ameaças</h2>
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
            const suggestion = finding.fix_suggestion || finding.recommendation || "Sem sugestão registrada.";
            const dataFlow = Array.isArray(finding.data_flow) && finding.data_flow.length
                ? finding.data_flow.map(step => `${{text(step.stage)}}: ${{text(step.detail || step.value || step.name)}}`).join("\\n")
                : "Fluxo de dados não informado.";

            return `
                <tr class="detail-row" hidden>
                    <td colspan="9">
                        <div class="detail">
                            <div class="detail-box"><strong>Evidência</strong><code>${{escapeHtml(finding.evidence)}}</code></div>
                            <div class="detail-box"><strong>Sugestão</strong><p>${{escapeHtml(suggestion)}}</p></div>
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
                    <td>${{escapeHtml(finding.baseline_status)}}</td>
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
    print(f"Relatório HTML salvo em: {saved_html_report}")
