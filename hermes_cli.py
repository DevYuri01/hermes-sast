import argparse
import csv
import io
import json
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

import hermes_engine
from core.dependency_audit import (
    DependencyAuditError,
    audit_dependencies,
    render_dependency_audit_html,
)
from core.dependency_inventory import build_cyclonedx_bom, collect_dependency_inventory
from core.url_audit import (
    DEFAULT_MAX_ASSETS,
    DEFAULT_MAX_REDIRECTS,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_URL_AUDIT_OPTIONS,
    UrlAuditOptions,
    UrlAuditError,
    audit_url,
)


EXIT_OK = 0
EXIT_GATE_FAILED = 1
EXIT_OPERATIONAL_ERROR = 2

OUTPUT_FORMATS = ("json", "csv", "html", "sarif")
SCAN_MODES = ("quick", "deep")
FAIL_ON_LEVELS = ("none", "low", "medium", "high", "critical")
SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
FAIL_ON_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
INTERACTIVE_FORMATS = OUTPUT_FORMATS + ("none",)
DEPENDENCY_AUDIT_FORMATS = ("html", "json")
INTERACTIVE_ANALYSIS_TYPES = ("arquivo", "url", "dependencias")
CHOICE_LABELS = {
    "arquivo": "Análise de arquivo e código",
    "url": "Auditoria de URL",
    "dependencias": "Auditoria de dependências",
}
CHOICE_DESCRIPTIONS = {
    "arquivo": "arquivo, pasta ou diff",
    "url": "página pública",
    "dependencias": "consulta opcional à OSV",
    "quick": "rápido",
    "deep": "mais completo",
    "json": "automação",
    "csv": "planilha",
    "html": "visual",
    "sarif": "GitHub",
    "none": "não bloqueia",
    "low": "qualquer achado",
    "medium": "médio+",
    "high": "alto+",
    "critical": "crítico",
}
ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "muted": "\033[2m",
    "cyan": "\033[36m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "red": "\033[31m",
    "magenta": "\033[35m",
    "orange": "\033[38;5;208m",
}
SEVERITY_COLORS = {
    "CRITICAL": "red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
}
CSV_COLUMNS = [
    "type",
    "category",
    "severity",
    "file",
    "full_path",
    "line",
    "function",
    "variable",
    "description",
    "owasp",
    "cwe",
    "evidence",
    "recommendation",
    "confidence",
    "rule_id",
    "source",
    "sink",
    "data_flow",
    "validation_status",
    "confidence_reason",
    "fix_suggestion",
    "introduced_in_diff",
    "cvss_score",
    "cvss_severity",
    "cvss_vector",
    "cvss_version",
    "fingerprint",
    "baseline_status",
]


class HermesCliError(Exception):
    pass


class HermesCliExit(Exception):
    pass


def build_parser():
    parser = argparse.ArgumentParser(
        prog="hermes",
        description="CLI local para executar scans do Hermes SAST.",
    )
    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser(
        "scan",
        help="Analisa um arquivo, diretório ou diff.",
    )
    scan_parser.add_argument("target", help="Arquivo, diretório ou diff a ser analisado.")
    scan_parser.add_argument(
        "--mode",
        choices=SCAN_MODES,
        default="quick",
        help="Modo de análise da engine. Padrão: quick.",
    )
    scan_parser.add_argument(
        "--format",
        choices=OUTPUT_FORMATS,
        default="json",
        help="Formato de saída. Padrão: json.",
    )
    scan_parser.add_argument(
        "--output",
        help="Arquivo de destino. Quando omitido, a saída vai para stdout.",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_LEVELS,
        default="none",
        help="Falha se houver achado no nível informado ou superior. Padrão: none.",
    )
    scan_parser.add_argument(
        "--diff",
        action="store_true",
        help="Força o alvo a ser analisado como diff, mesmo sem extensão .diff.",
    )
    scan_parser.add_argument(
        "--baseline",
        help="JSON com fingerprints conhecidos para separar achados known/new.",
    )
    scan_parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Desativa o cache incremental para scans de diretório.",
    )
    scan_parser.add_argument(
        "--cache-path",
        help="Arquivo JSON do cache incremental. Padrão: ~/.hermes/cache/.",
    )
    scan_parser.add_argument(
        "--max-file-size-mb",
        type=float,
        default=2.0,
        help="Tamanho máximo por arquivo em MB. Use 0 para não limitar. Padrão: 2.",
    )
    scan_parser.set_defaults(func=run_scan_command)

    sbom_parser = subparsers.add_parser(
        "sbom",
        help="Gera um SBOM CycloneDX a partir dos manifests de dependencias locais.",
    )
    sbom_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Diretorio do projeto ou manifest especifico. Padrao: diretorio atual.",
    )
    sbom_parser.add_argument(
        "--output",
        help="Arquivo JSON de destino. Quando omitido, o SBOM vai para stdout.",
    )
    sbom_parser.set_defaults(func=run_sbom_command)

    dependencies_parser = subparsers.add_parser(
        "deps",
        help="Comandos para inventário e auditoria de dependências.",
    )
    dependencies_parser.set_defaults(func=run_dependencies_command)
    dependency_commands = dependencies_parser.add_subparsers(dest="dependency_command")
    dependency_audit_parser = dependency_commands.add_parser(
        "audit",
        help="Consulta advisories da OSV para versões exatas de dependências locais.",
    )
    dependency_audit_parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Diretório do projeto ou manifest específico. Padrão: diretório atual.",
    )
    dependency_audit_parser.add_argument(
        "--format",
        choices=DEPENDENCY_AUDIT_FORMATS,
        default="html",
        help="Formato do relatório. Padrão: html.",
    )
    dependency_audit_parser.add_argument(
        "--output",
        help="Arquivo de destino. Quando omitido, salva em reports/.",
    )
    dependency_audit_parser.add_argument(
        "--timeout",
        type=int,
        default=15,
        help="Timeout da consulta OSV em segundos. Padrão: 15.",
    )
    dependency_audit_parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_LEVELS,
        default="none",
        help="Falha se houver advisory com severidade no nível informado ou superior.",
    )
    dependency_audit_parser.set_defaults(func=run_dependency_audit_command)

    url_parser = subparsers.add_parser(
        "url",
        help="Audita passivamente uma página pública, seus redirects e assets de frontend.",
    )
    url_parser.add_argument("target", help="URL HTTP(S) pública a ser analisada.")
    url_parser.add_argument("--format", choices=OUTPUT_FORMATS, default="json", help="Formato de saída. Padrão: json.")
    url_parser.add_argument("--output", help="Arquivo de destino. Quando omitido, a saída vai para stdout.")
    url_parser.add_argument("--fail-on", choices=FAIL_ON_LEVELS, default="none", help="Falha se houver achado no nível informado ou superior.")
    url_parser.add_argument("--timeout", type=int, default=DEFAULT_URL_AUDIT_OPTIONS.timeout, help="Timeout por requisição em segundos. Padrão: 10.")
    url_parser.add_argument("--max-redirects", type=int, default=DEFAULT_URL_AUDIT_OPTIONS.max_redirects, help="Máximo de redirects HTTP. Padrão: 5.")
    url_parser.add_argument("--max-assets", type=int, default=DEFAULT_URL_AUDIT_OPTIONS.max_assets, help="Máximo de bundles JavaScript analisados. Padrão: 30.")
    url_parser.add_argument("--max-response-kb", type=int, default=DEFAULT_URL_AUDIT_OPTIONS.max_response_bytes // 1024, help="Tamanho máximo por resposta em KB. Padrão: 2048.")
    url_parser.add_argument("--include-third-party-assets", action="store_true", help="Analisa também JavaScript de terceiros referenciado pela página.")
    url_parser.add_argument("--allow-private-network", action="store_true", help="Permite URLs internas, loopback e redes privadas. Use somente em ambiente autorizado.")
    url_parser.add_argument("--expand-public-surface", action="store_true", help="Consulta CT logs pÃºblicos para enriquecer hosts relacionados.")
    url_parser.add_argument("--public-timeout", type=int, default=DEFAULT_URL_AUDIT_OPTIONS.public_enrichment_timeout, help="Timeout do enriquecimento pÃºblico em segundos. PadrÃ£o: 3.")
    url_parser.add_argument("--max-public-hosts", type=int, default=DEFAULT_URL_AUDIT_OPTIONS.max_enriched_hosts, help="MÃ¡ximo de hosts retornados pelo enriquecimento pÃºblico. PadrÃ£o: 20.")
    url_parser.set_defaults(func=run_url_command)

    interactive_parser = subparsers.add_parser(
        "interactive",
        help="Abre uma interface guiada no terminal.",
    )
    interactive_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Desativa cores ANSI na interface interativa.",
    )
    interactive_parser.set_defaults(func=run_interactive_command)

    run_parser = subparsers.add_parser(
        "run",
        help="Alias comercial para abrir a interface interativa.",
    )
    run_parser.add_argument(
        "--no-color",
        action="store_true",
        help="Desativa cores ANSI na interface interativa.",
    )
    run_parser.set_defaults(func=run_interactive_command)
    return parser


def run_scan_command(args):
    target = Path(args.target)
    if args.max_file_size_mb < 0:
        raise HermesCliError("--max-file-size-mb deve ser zero ou positivo.")

    result = scan_target(
        target,
        scan_mode=args.mode,
        force_diff=args.diff,
        baseline_path=args.baseline,
        use_cache=not args.no_cache,
        cache_path=args.cache_path,
        max_file_size=megabytes_to_bytes(args.max_file_size_mb),
    )
    output = render_output(result, args.format)
    saved_path = write_output(output, resolve_output_path(args.output, args.format))

    if saved_path:
        print_export_complete(saved_path, args.format, result, use_color=sys.stdout.isatty())

    if gate_failed(result["findings"], args.fail_on):
        return EXIT_GATE_FAILED

    return EXIT_OK


def run_sbom_command(args):
    target = Path(args.target)
    if not target.exists():
        raise HermesCliError(f"Caminho nao encontrado: {target}")

    inventory = collect_dependency_inventory(target)
    bom = build_cyclonedx_bom(inventory)
    output = json.dumps(bom, indent=2, ensure_ascii=False) + "\n"
    saved_path = write_output(output, resolve_output_path(args.output, "json"))

    if saved_path:
        print()
        print_colored("SBOM exportado", "green", sys.stdout.isatty())
        print_panel_line("Formato", "CycloneDX 1.5 JSON", sys.stdout.isatty())
        print_panel_line("Arquivo", str(saved_path), sys.stdout.isatty())
        print_panel_line("Abrir", file_uri(saved_path), sys.stdout.isatty())
        print_panel_line("Componentes", inventory["summary"]["component_count"], sys.stdout.isatty())
        print_panel_line("Manifests", inventory["summary"]["manifest_count"], sys.stdout.isatty())

    return EXIT_OK


def run_dependencies_command(_args):
    raise HermesCliError("Use 'hermes deps audit <diretório>' para consultar advisories.")


def run_dependency_audit_command(args):
    target = Path(args.target)
    if not target.exists():
        raise HermesCliError(f"Caminho não encontrado: {target}")

    try:
        audit = audit_dependencies(target, timeout=args.timeout)
    except DependencyAuditError as error:
        raise HermesCliError(str(error)) from error

    if args.format == "html":
        output = render_dependency_audit_html(audit)
    else:
        output = json.dumps(audit, indent=2, ensure_ascii=False) + "\n"

    default_path = Path("reports") / f"hermes_dependency_audit.{output_extension(args.format)}"
    destination = resolve_output_path(args.output or default_path, args.format)
    saved_path = write_output(output, destination)

    print()
    print_colored("Auditoria de dependências concluída", "green", sys.stdout.isatty())
    print_panel_line("Formato", args.format, sys.stdout.isatty())
    print_panel_line("Arquivo", str(saved_path), sys.stdout.isatty())
    print_panel_line("Abrir", file_uri(saved_path), sys.stdout.isatty())
    print_panel_line("Componentes consultados", audit["summary"]["components_checked"], sys.stdout.isatty())
    print_panel_line("Componentes afetados", audit["summary"]["components_affected"], sys.stdout.isatty())
    print_panel_line("Advisories", audit["summary"]["advisories_found"], sys.stdout.isatty())
    print_panel_line("Ignorados sem versão exata", audit["summary"]["components_skipped"], sys.stdout.isatty())

    if dependency_audit_gate_failed(audit, args.fail_on):
        print_colored(
            f"Gate falhou: advisory {args.fail_on.upper()} ou superior encontrado.",
            "red",
            sys.stdout.isatty(),
        )
        return EXIT_GATE_FAILED
    return EXIT_OK


def run_url_command(args):
    try:
        options = UrlAuditOptions(
            timeout=args.timeout,
            max_redirects=args.max_redirects,
            max_assets=args.max_assets,
            max_response_bytes=args.max_response_kb * 1024,
            include_third_party_assets=args.include_third_party_assets,
            allow_private_network=args.allow_private_network,
            enable_public_enrichment=args.expand_public_surface,
            public_enrichment_timeout=args.public_timeout,
            max_enriched_hosts=args.max_public_hosts,
        )
        result = audit_url(
            args.target,
            options=options,
        )
    except UrlAuditError as error:
        raise HermesCliError(str(error)) from error

    output = render_output(result, args.format)
    saved_path = write_output(output, resolve_output_path(args.output, args.format))
    if saved_path:
        print_export_complete(saved_path, args.format, result, use_color=sys.stdout.isatty())

    return EXIT_GATE_FAILED if gate_failed(result["findings"], args.fail_on) else EXIT_OK


def run_interactive_command(args):
    use_color = not args.no_color
    use_animation = use_color and sys.stdout.isatty()
    print_banner(use_color)
    print_colored("Atalhos: Enter padrão | h ajuda | q sair | / comandos", "muted", use_color)

    analysis_type = prompt_choice(
        "Menu principal",
        INTERACTIVE_ANALYSIS_TYPES,
        default="arquivo",
        help_text="Escolha uma opção para iniciar.",
    )

    if analysis_type == "dependencias":
        return run_interactive_dependency_audit(use_color, use_animation)

    if analysis_type == "url":
        target = prompt_url()
        include_third_party_assets = prompt_yes_no(
            "Analisar JavaScript de terceiros?", default=False
        )
        expand_public_surface = prompt_yes_no(
            "Expandir ativos públicos relacionados?", default=True
        )
        allow_private_network = prompt_yes_no(
            "Permitir URL de rede privada?", default=False
        )
        url_options = UrlAuditOptions(
            include_third_party_assets=include_third_party_assets,
            allow_private_network=allow_private_network,
            enable_public_enrichment=expand_public_surface,
        )
        operation_label = "Hermes auditando URL"
        operation = lambda: audit_url(target, options=url_options)
    else:
        target = prompt_target()
        mode = prompt_choice(
            "Como você quer analisar?",
            SCAN_MODES,
            default="quick",
            help_text="quick para rotina; deep antes de PR.",
        )
        force_diff = should_prompt_diff(target) and prompt_yes_no(
            "Este arquivo parece um patch/diff. Tratar como diff de PR?", default=True
        )
        operation_label = "Hermes analisando código"
        operation = lambda: scan_target(target, scan_mode=mode, force_diff=force_diff)

    output_format = prompt_choice(
        "Qual saída você quer gerar?",
        INTERACTIVE_FORMATS,
        default="html",
        help_text="html para ler; json/sarif para pipeline.",
    )
    output_path = None

    if output_format != "none":
        default_path = default_interactive_output(output_format, analysis_type).resolve()
        output_path = resolve_output_path(
            prompt_text(
                "Onde salvar o relatório?",
                default=str(default_path),
                help_text="Enter salva no caminho exibido. Aceita pasta, arquivo ou nome sem extensão.",
            ),
            output_format,
        )

    if analysis_type == "arquivo":
        fail_on = prompt_choice(
            "Quando o Hermes deve falhar o comando?",
            FAIL_ON_LEVELS,
            default="none",
            help_text="high costuma ser bom para CI.",
        )
    else:
        fail_on = "none"

    print()
    try:
        result = run_with_spinner(operation_label, operation, use_animation, use_color)
    except UrlAuditError as error:
        raise HermesCliError(str(error)) from error
    saved_path = None

    if output_format != "none":
        output = render_output(result, output_format)
        saved_path = write_output(output, output_path)

    print_interactive_summary(result, use_color)

    if saved_path:
        print_export_complete(saved_path, output_format, result, use_color)

    if analysis_type == "arquivo" and gate_failed(result["findings"], fail_on):
        print_colored(
            f"Gate falhou: achado {fail_on.upper()} ou superior encontrado.",
            "red",
            use_color,
        )
        return EXIT_GATE_FAILED

    if analysis_type == "arquivo":
        print_colored("Gate aprovado.", "green", use_color)
    return EXIT_OK


def run_interactive_dependency_audit(use_color, use_animation):
    target = prompt_dependency_target()
    consent = prompt_yes_no(
        "Consultar a OSV agora? Envia apenas nome, ecossistema e versão exata.",
        default=False,
    )
    if not consent:
        print_colored("Consulta não executada. Nenhum dado foi enviado.", "muted", use_color)
        return EXIT_OK

    output_format = prompt_choice(
        "Qual relatório você quer gerar?",
        DEPENDENCY_AUDIT_FORMATS,
        default="html",
        help_text="html para leitura; json para automação.",
    )
    default_path = default_interactive_output(output_format, "dependencias").resolve()
    output_path = resolve_output_path(
        prompt_text(
            "Onde salvar o relatório?",
            default=str(default_path),
            help_text="Enter salva no caminho exibido. Aceita pasta, arquivo ou nome sem extensão.",
        ),
        output_format,
    )

    try:
        audit = run_with_spinner(
            "Hermes auditando dependências",
            lambda: audit_dependencies(target),
            use_animation,
            use_color,
        )
    except DependencyAuditError as error:
        raise HermesCliError(str(error)) from error

    output = (
        render_dependency_audit_html(audit)
        if output_format == "html"
        else json.dumps(audit, indent=2, ensure_ascii=False) + "\n"
    )
    saved_path = write_output(output, output_path)
    print_dependency_audit_summary(audit, use_color)
    print_dependency_audit_export_complete(saved_path, output_format, audit, use_color)
    return EXIT_OK


def scan_target(
    target,
    scan_mode="quick",
    force_diff=False,
    baseline_path=None,
    use_cache=True,
    cache_path=None,
    max_file_size=hermes_engine.DEFAULT_MAX_FILE_SIZE,
):
    if not target.exists():
        raise HermesCliError(f"Caminho não encontrado: {target}")

    if force_diff or target.suffix.lower() == ".diff":
        if not target.is_file():
            raise HermesCliError(f"Diff precisa ser um arquivo: {target}")
        return hermes_engine.scan_diff(target, scan_mode=scan_mode, baseline_path=baseline_path)

    if target.is_dir():
        return hermes_engine.scan_directory(
            target,
            scan_mode=scan_mode,
            baseline_path=baseline_path,
            use_cache=use_cache,
            cache_path=cache_path,
            max_file_size=max_file_size,
        )

    if target.is_file():
        if not hermes_engine.is_supported_file(target):
            raise HermesCliError(f"Tipo de arquivo não suportado: {target}")
        return hermes_engine.scan_file(
            target,
            scan_mode=scan_mode,
            baseline_path=baseline_path,
            max_file_size=max_file_size,
        )

    raise HermesCliError(f"Alvo inválido: {target}")


def megabytes_to_bytes(size_mb):
    if size_mb == 0:
        return None
    return int(size_mb * 1024 * 1024)


def render_output(result, output_format):
    if output_format == "json":
        return render_json(result)
    if output_format == "csv":
        return render_csv(result)
    if output_format == "html":
        return hermes_engine.render_html_report(result["findings"], result["metadata"])
    if output_format == "sarif":
        return render_sarif(result)
    raise HermesCliError(f"Formato de saída inválido: {output_format}")


def render_json(result):
    payload = {
        "metadata": result.get("metadata", {}),
        "findings": [finding.to_dict() for finding in result.get("findings", [])],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_csv(result):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()

    for finding in result.get("findings", []):
        row = finding.to_dict()
        writer.writerow({column: csv_value(row.get(column, "")) for column in CSV_COLUMNS})

    return buffer.getvalue()


def render_sarif(result):
    findings = result.get("findings", [])
    rules = build_sarif_rules(findings)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Hermes SAST",
                        "informationUri": "https://github.com/",
                        "rules": rules,
                    }
                },
                "results": [finding_to_sarif_result(finding) for finding in findings],
                "properties": {
                    "metadata": result.get("metadata", {}),
                },
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def build_sarif_rules(findings):
    rules_by_id = {}
    for finding in findings:
        rule_id = finding.rule_id or finding.vuln_type
        if rule_id in rules_by_id:
            continue

        rules_by_id[rule_id] = {
            "id": rule_id,
            "name": finding.vuln_type,
            "shortDescription": {"text": finding.vuln_type},
            "fullDescription": {"text": finding.description or finding.vuln_type},
            "help": {"text": finding.fix_suggestion or finding.recommendation or ""},
            "properties": {
                "category": finding.category,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "cwe": finding.cwe,
                "owasp": finding.owasp,
            },
        }
    return list(rules_by_id.values())


def finding_to_sarif_result(finding):
    result = {
        "ruleId": finding.rule_id or finding.vuln_type,
        "level": sarif_level(finding.severity),
        "message": {
            "text": f"{finding.vuln_type}: {finding.description or finding.evidence}"
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": sarif_artifact_uri(finding)},
                    "region": {"startLine": max(int(finding.line or 1), 1)},
                }
            }
        ],
        "properties": {
            "severity": finding.severity,
            "category": finding.category,
            "confidence": finding.confidence,
            "validation_status": finding.validation_status,
            "confidence_reason": finding.confidence_reason,
            "introduced_in_diff": finding.introduced_in_diff,
            "source": finding.source,
            "sink": finding.sink,
            "evidence": finding.evidence,
            "fix_suggestion": finding.fix_suggestion,
            "cvss_score": finding.cvss_score,
            "cvss_severity": finding.cvss_severity,
            "cwe": finding.cwe,
            "owasp": finding.owasp,
            "data_flow": finding.data_flow,
            "fingerprint": finding.fingerprint,
            "baseline_status": finding.baseline_status,
        },
    }
    return result


def sarif_level(severity):
    if severity in {"CRITICAL", "HIGH"}:
        return "error"
    if severity == "MEDIUM":
        return "warning"
    return "note"


def sarif_artifact_uri(finding):
    raw_path = finding.full_path or finding.file
    path = Path(raw_path)
    try:
        if path.is_absolute():
            path = path.relative_to(Path.cwd())
    except ValueError:
        pass
    return path.as_posix()


def csv_value(value):
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return value


def write_output(output, output_path):
    if not output_path:
        sys.stdout.write(output)
        return None

    destination = Path(output_path)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(output, encoding="utf-8")
    except OSError as error:
        raise HermesCliError(
            f"Não foi possível salvar o relatório em {destination.resolve()}: {error}"
        ) from error
    return destination.resolve()


def resolve_output_path(output_path, output_format):
    if not output_path:
        return None

    destination = Path(output_path)
    if destination.exists() and destination.is_dir():
        return destination / default_output_filename(output_format)

    if not destination.suffix:
        return destination.with_suffix(f".{output_extension(output_format)}")

    return destination


def default_output_filename(output_format):
    return f"hermes_report.{output_extension(output_format)}"


def output_extension(output_format):
    return "sarif" if output_format == "sarif" else output_format


def print_banner(use_color):
    line = "=" * 72
    logo = [
        "      ___           ___           ___           ___           ___           ___",
        "     /\\__\\         /\\  \\         /\\  \\         /\\__\\         /\\  \\         /\\  \\",
        "    /:/  /        /::\\  \\       /::\\  \\       /::|  |       /::\\  \\       /::\\  \\",
        "   /:/__/        /:/\\:\\  \\     /:/\\:\\  \\     /:|:|  |      /:/\\:\\  \\     /:/\\ \\  \\",
        "  /::\\  \\ ___   /::\\~\\:\\  \\   /::\\~\\:\\  \\   /:/|:|__|__   /::\\~\\:\\  \\   _\\:\\~\\ \\  \\",
        " /:/\\:\\  /\\__\\ /:/\\:\\ \\:\\__\\ /:/\\:\\ \\:\\__\\ /:/ |::::\\__\\ /:/\\:\\ \\:\\__\\ /\\ \\:\\ \\ \\__\\",
        " \\/__\\:\\/:/  / \\:\\~\\:\\ \\/__/ \\/_|::\\/:/  / \\/__/~~/:/  / \\:\\~\\:\\ \\/__/ \\:\\ \\:\\ \\/__/",
        "      \\::/  /   \\:\\ \\:\\__\\      |:|::/  /        /:/  /   \\:\\ \\:\\__\\    \\:\\ \\:\\__\\",
        "      /:/  /     \\:\\ \\/__/      |:|\\/__/        /:/  /     \\:\\ \\/__/     \\:\\/:/  /",
        "     /:/  /       \\:\\__\\        |:|  |         /:/  /       \\:\\__\\        \\::/  /",
        "     \\/__/         \\/__/         \\|__|         \\/__/         \\/__/         \\/__/",
    ]
    print_colored(line, "orange", use_color)
    print_colored("  * Welcome to Hermes SAST", "orange", use_color)
    print()
    for logo_line in logo:
        print_colored(f"  {logo_line}", "orange", use_color)
    print()
    print_colored("  defensive static analysis for code review, PRs and AI-era apps", "muted", use_color)
    print_colored(line, "orange", use_color)
    print()


def print_interactive_summary(result, use_color):
    findings = result.get("findings", [])
    metadata = result.get("metadata", {})
    severity_counts = metadata.get("findings_by_severity", {})
    changed_files = metadata.get("changed_files", [])

    print()
    print_colored("Scan summary", "bold", use_color)
    print_panel_line("Arquivos analisados", metadata.get("total_files_scanned", 0), use_color)
    if changed_files:
        print_panel_line("Arquivos alterados", metadata.get("changed_files_count", len(changed_files)), use_color)
    print_panel_line("Achados", len(findings), use_color)
    print_panel_line("Risk score", metadata.get("risk_score", 0), use_color)
    print_panel_line("Maior severidade", metadata.get("highest_severity", "NONE"), use_color)
    if metadata.get("introduced_findings_count"):
        print_panel_line("Achados introduzidos", metadata.get("introduced_findings_count"), use_color)
        print_panel_line("Maior severidade nova", metadata.get("introduced_highest_severity", "NONE"), use_color)

    print()
    print_colored("Severidade", "bold", use_color)
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        color = SEVERITY_COLORS.get(severity, "cyan")
        count = severity_counts.get(severity, 0)
        print_colored(f"{severity:<8} {count:>3}", color, use_color)

    print_url_surface_summary(metadata, use_color)

    if not findings:
        print()
        print_colored("Nenhum achado encontrado.", "green", use_color)
        return

    print()
    print_colored("Top achados", "bold", use_color)
    for finding in sorted(findings, key=finding_sort_key)[:8]:
        color = SEVERITY_COLORS.get(finding.severity, "cyan")
        location = f"{finding.file}:{finding.line}"
        line = f"{finding.severity:<8} {finding.vuln_type:<34} {location}"
        print_colored(line, color, use_color)
        if finding.fix_suggestion:
            print_colored(f"  fix: {truncate(finding.fix_suggestion, 96)}", "muted", use_color)


def print_export_complete(saved_path, output_format, result, use_color):
    metadata = result.get("metadata", {})
    findings = result.get("findings", [])
    print()
    print_colored("Export complete", "green", use_color)
    print_panel_line("Formato", output_format, use_color)
    print_panel_line("Arquivo", str(saved_path), use_color)
    print_panel_line("Abrir", file_uri(saved_path), use_color)
    print_panel_line("Achados", len(findings), use_color)
    print_panel_line("Maior severidade", metadata.get("highest_severity", "NONE"), use_color)
    print_url_surface_summary(metadata, use_color)


def print_url_surface_summary(metadata, use_color):
    url_audit = metadata.get("url_audit", {})
    surface = url_audit.get("surface_inventory", {})
    if not surface:
        return

    counts = surface.get("counts", {})
    titles = [signal.get("title", "") for signal in surface.get("exposure_signals", []) if signal.get("title")]
    hosts_preview = ", ".join(surface.get("subdomains", [])[:4]) or "Nenhum"

    print()
    print_colored("Attack surface passiva", "bold", use_color)
    print_panel_line(
        "Score",
        f"{surface.get('attack_surface_score', 0)} ({surface.get('attack_surface_posture', 'N/A')})",
        use_color,
    )
    print_panel_line("Hosts relacionados", counts.get("related_hosts", 0), use_color)
    print_panel_line("Hosts públicos", counts.get("public_subdomains", 0), use_color)
    print_panel_line("Rotas observadas", counts.get("routes", 0), use_color)
    print_panel_line("Origens externas", counts.get("external_origins", 0), use_color)
    print_panel_line("Artefatos passivos", counts.get("passive_resources", 0), use_color)
    print_panel_line("Hosts", truncate(hosts_preview, 96), use_color)
    if titles:
        print_panel_line("Sinais", truncate(", ".join(titles), 96), use_color)


def print_dependency_audit_summary(audit, use_color):
    summary = audit["summary"]
    print()
    print_colored("Resumo da auditoria de dependências", "bold", use_color)
    print_panel_line("Componentes encontrados", summary["components_discovered"], use_color)
    print_panel_line("Componentes consultados", summary["components_checked"], use_color)
    print_panel_line("Componentes afetados", summary["components_affected"], use_color)
    print_panel_line("Advisories", summary["advisories_found"], use_color)
    print_panel_line("Ignorados sem versão exata", summary["components_skipped"], use_color)


def print_dependency_audit_export_complete(saved_path, output_format, audit, use_color):
    print()
    print_colored("Relatório de dependências exportado", "green", use_color)
    print_panel_line("Formato", output_format, use_color)
    print_panel_line("Arquivo", str(saved_path), use_color)
    print_panel_line("Abrir", file_uri(saved_path), use_color)
    print_panel_line("Advisories", audit["summary"]["advisories_found"], use_color)


def run_with_spinner(label, operation, enabled, use_color):
    if not enabled:
        print_colored("Executando análise estática...", "cyan", use_color)
        return operation()

    result = {}
    error = {}

    def worker():
        try:
            result["value"] = operation()
        except Exception as exc:  # pragma: no cover - re-raised in main thread
            error["value"] = exc

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    frames = ["|", "/", "-", "\\"]
    index = 0
    while thread.is_alive():
        frame = frames[index % len(frames)]
        sys.stdout.write("\r" + colorize(f"[{frame}] {label}...", "orange", use_color))
        sys.stdout.flush()
        time.sleep(0.08)
        index += 1

    thread.join()
    sys.stdout.write("\r" + " " * (len(label) + 12) + "\r")
    sys.stdout.flush()

    if "value" in error:
        raise error["value"]

    print_colored("[ok] Análise concluída.", "green", use_color)
    return result["value"]


def print_panel_line(label, value, use_color):
    label_text = f"{label}:"
    print(f"  {colorize(label_text, 'muted', use_color):<24} {value}")


def file_uri(path):
    return Path(path).resolve().as_uri()


def finding_sort_key(finding):
    return (-SEVERITY_RANK.get(finding.severity, 0), finding.file, finding.line, finding.vuln_type)


def prompt_target():
    while True:
        value = prompt_text(
            "O que você quer analisar?",
            help_text=(
                "arquivo, pasta ou .diff/.patch. Ex: samples\\vulnerable_script.js"
            ),
        )
        if not value:
            print("Informe um arquivo, pasta ou diff para continuar.")
            continue

        target = Path(value).expanduser()
        if not target.exists():
            print(f"Caminho não encontrado: {target}")
            print("Dica: arraste o arquivo para o terminal ou cole o caminho completo entre aspas.")
            continue

        if target.is_dir():
            return target

        if target.is_file():
            suffix = target.suffix.lower()
            if hermes_engine.is_supported_file(target) or suffix in {".diff", ".patch"}:
                return target

            print(f"Tipo de arquivo não reconhecido para scan direto: {suffix or 'sem extensão'}")
            if prompt_yes_no("Você quer tentar analisar este arquivo como diff/patch?", default=True):
                return target
            continue

        print(f"Alvo inválido: {target}")


def prompt_url():
    while True:
        value = prompt_text(
            "Qual URL você quer auditar?",
            help_text="Use http:// ou https://. Ex: https://app.exemplo.com/login",
        )
        parsed = urlparse(value)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            return value

        print("Informe uma URL HTTP(S) válida.")


def prompt_dependency_target():
    while True:
        value = prompt_text(
            "Qual projeto ou manifest você quer auditar?",
            default=".",
            help_text="Pasta do projeto ou requirements.txt, pyproject.toml, package.json ou lockfile.",
        )
        target = Path(value).expanduser()
        if target.exists():
            return target
        print(f"Caminho não encontrado: {target}")


def prompt_text(label, default="", help_text=""):
    while True:
        if help_text:
            print(f"  {help_text}")
        suffix = f" [{default}]" if default else ""
        value = input(f"> {label}{suffix}: ").strip()
        if not value:
            return default

        normalized = strip_outer_quotes(value)
        if handle_prompt_command(normalized):
            continue

        return normalized


def prompt_choice(label, choices, default, help_text=""):
    choices = tuple(choices)
    while True:
        print()
        print(f"{label}:")
        if help_text:
            print(f"  {help_text}")
        for index, choice in enumerate(choices, start=1):
            marker = " (padrão)" if choice == default else ""
            description = choice_description(label, choice)
            detail = f" - {description}" if description else ""
            print(f"  {index}. {choice_label(choice)}{marker}{detail}")

        answer = prompt_text("Escolha", default=default).lower()
        if answer in choices:
            return answer
        if answer.isdigit():
            position = int(answer)
            if 1 <= position <= len(choices):
                return choices[position - 1]

        valid_numbers = f"1-{len(choices)}"
        valid_names = ", ".join(choice_label(choice) for choice in choices)
        print(f"Opção inválida: {answer}")
        print(f"Escolha um número ({valid_numbers}) ou uma destas opções: {valid_names}.")


def choice_description(label, choice):
    normalized_label = label.lower()
    if choice == "none" and "saída" in normalized_label:
        return "não salva relatório"
    return CHOICE_DESCRIPTIONS.get(choice, "")


def choice_label(choice):
    return CHOICE_LABELS.get(choice, choice)


def prompt_yes_no(label, default=False):
    default_text = "s" if default else "n"
    while True:
        answer = prompt_text(f"{label} (s/n)", default=default_text).lower()
        if answer in {"s", "sim", "y", "yes"}:
            return True
        if answer in {"n", "nao", "não", "no"}:
            return False
        print(f"Opção inválida: {answer}")


def handle_prompt_command(value):
    lowered = value.lower()
    if lowered in {"h", "help"}:
        print_interactive_help()
        return True
    if lowered in {"q", "quit", "exit"}:
        raise HermesCliExit()
    if lowered.startswith("/") or lowered.startswith("\\"):
        command = "/" + lowered[1:]
        if command in {"/", ""}:
            print_command_suggestions("")
            return True
        if command == "/help":
            print_interactive_help()
            return True
        if command == "/samples":
            print_samples()
            return True
        if command == "/formats":
            print_formats()
            return True
        if command == "/gates":
            print_gates()
            return True
        if command == "/quit":
            raise HermesCliExit()

        print_command_suggestions(command)
        return True

    return False


def print_command_suggestions(prefix):
    commands = {
        "/help": "mostra atalhos e comandos",
        "/samples": "lista exemplos vulneráveis do projeto",
        "/formats": "mostra formatos de relatório",
        "/gates": "mostra níveis de gate",
        "/quit": "sai da interface",
    }
    matches = [
        (command, description)
        for command, description in commands.items()
        if command.startswith(prefix)
    ] or list(commands.items())

    print()
    print("Comandos disponíveis:")
    for command, description in matches:
        print(f"  {command:<10} {description}")


def print_interactive_help():
    print()
    print("Atalhos do modo interativo:")
    print("  Enter       aceita o valor padrão")
    print("  1-5         seleciona opções numéricas")
    print("  h           mostra esta ajuda")
    print("  q           sai da interface")
    print("  / ou \\      lista comandos sugeridos")
    print("  /samples    lista exemplos do projeto")
    print("  /formats    lista formatos de saída")
    print("  /gates      lista gates de severidade")


def print_samples():
    samples_dir = Path("samples")
    print()
    print("Exemplos disponíveis:")
    if not samples_dir.exists():
        print("  pasta samples não encontrada")
        return
    for path in sorted(samples_dir.rglob("*")):
        if path.is_file() and hermes_engine.is_supported_file(path):
            print(f"  {path}")


def print_formats():
    print()
    print("Formatos de relatório:")
    for output_format in OUTPUT_FORMATS:
        print(f"  {output_format:<6} {CHOICE_DESCRIPTIONS.get(output_format, '')}")


def print_gates():
    print()
    print("Gates de severidade:")
    for level in FAIL_ON_LEVELS:
        print(f"  {level:<8} {CHOICE_DESCRIPTIONS.get(level, '')}")


def should_prompt_diff(target):
    if target.suffix.lower() == ".diff":
        return False
    return target.is_file() and not hermes_engine.is_supported_file(target)


def default_interactive_output(output_format, analysis_type="arquivo"):
    report_name = {
        "url": "hermes_url_audit_report",
        "dependencias": "hermes_dependency_audit",
    }.get(analysis_type, "hermes_interactive_report")
    return Path("reports") / f"{report_name}.{output_extension(output_format)}"


def strip_outer_quotes(value):
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def truncate(text, limit):
    text = str(text)
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def print_colored(text, color, enabled):
    print(colorize(text, color, enabled))


def colorize(text, color, enabled):
    if not enabled:
        return text
    prefix = ANSI.get(color, "")
    reset = ANSI["reset"] if prefix else ""
    return f"{prefix}{text}{reset}"


def gate_failed(findings, fail_on):
    if fail_on == "none":
        return False

    threshold = FAIL_ON_RANK[fail_on]
    return any(SEVERITY_RANK.get(finding.severity, 0) >= threshold for finding in findings)


def dependency_audit_gate_failed(audit, fail_on):
    if fail_on == "none":
        return False

    threshold = FAIL_ON_RANK[fail_on]
    return any(
        SEVERITY_RANK.get(advisory.get("severity", ""), 0) >= threshold
        for component in audit.get("components", [])
        for advisory in component.get("advisories", [])
    )


def main(argv=None):
    parser = build_parser()
    try:
        if argv is None:
            argv = sys.argv[1:]
        if not argv:
            argv = ["interactive"]
        args = parser.parse_args(argv)
        return args.func(args)
    except HermesCliError as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL_ERROR
    except HermesCliExit:
        print("Hermes encerrado.")
        return EXIT_OK
    except SystemExit as exc:
        if isinstance(exc.code, int):
            return exc.code
        return EXIT_OPERATIONAL_ERROR


if __name__ == "__main__":
    sys.exit(main())
