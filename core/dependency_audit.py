import json
from datetime import datetime, timezone
from html import escape
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from core.dependency_inventory import collect_dependency_inventory, package_url


OSV_QUERY_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm"}
MAX_QUERY_BATCH_SIZE = 100
SEVERITY_ALIASES = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "MODERATE": "MEDIUM",
    "LOW": "LOW",
}


class DependencyAuditError(Exception):
    pass


def audit_dependencies(target_path, *, timeout=15, fetcher=None):
    """Query OSV only for exact local dependency versions."""
    if timeout <= 0:
        raise DependencyAuditError("Timeout da auditoria de dependências deve ser positivo.")

    inventory = collect_dependency_inventory(target_path)
    auditable, skipped = split_auditable_components(inventory["components"])
    fetcher = fetcher or query_osv_batch
    results = []

    for chunk in chunked(auditable, MAX_QUERY_BATCH_SIZE):
        queries = [osv_query(component) for component in chunk]
        response = fetcher({"queries": queries}, timeout=timeout)
        batch_results = response.get("results", []) if isinstance(response, dict) else []
        if len(batch_results) != len(chunk):
            raise DependencyAuditError("Resposta inválida da base de advisories: quantidade de resultados divergente.")

        for component, result in zip(chunk, batch_results):
            advisories = [normalize_advisory(vulnerability) for vulnerability in result.get("vulns", [])]
            results.append(component_audit_result(component, advisories))

    affected = [result for result in results if result["advisories"]]
    return {
        "schema": "hermes-dependency-audit/v1",
        "source": {
            "name": "OSV",
            "url": "https://osv.dev/",
            "query_endpoint": OSV_QUERY_BATCH_URL,
        },
        "generated_at": utc_timestamp(),
        "inventory": {
            "summary": inventory["summary"],
            "manifests": inventory["manifests"],
            "errors": inventory["errors"],
        },
        "summary": {
            "components_discovered": inventory["summary"]["component_count"],
            "components_checked": len(results),
            "components_affected": len(affected),
            "advisories_found": sum(len(result["advisories"]) for result in results),
            "components_skipped": len(skipped),
        },
        "components": results,
        "skipped_components": skipped,
    }


def split_auditable_components(components):
    auditable = []
    skipped = []
    for component in components:
        ecosystem = component.get("ecosystem", "")
        if ecosystem not in OSV_ECOSYSTEMS:
            skipped.append(skipped_component(component, "unsupported_ecosystem"))
        elif not component.get("version"):
            skipped.append(skipped_component(component, "version_not_locked"))
        else:
            auditable.append(component)
    return auditable, skipped


def skipped_component(component, reason):
    return {
        "ecosystem": component.get("ecosystem", ""),
        "name": component.get("name", ""),
        "version_spec": component.get("version_spec", ""),
        "reason": reason,
    }


def osv_query(component):
    return {
        "package": {
            "name": component["name"],
            "ecosystem": OSV_ECOSYSTEMS[component["ecosystem"]],
        },
        "version": component["version"],
    }


def query_osv_batch(payload, *, timeout):
    request = Request(
        OSV_QUERY_BATCH_URL,
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "Hermes-SAST-Dependency-Audit/0.1"},
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        raise DependencyAuditError(f"Base de advisories respondeu HTTP {error.code}.") from error
    except URLError as error:
        raise DependencyAuditError(f"Falha de rede ao consultar advisories: {error.reason}") from error
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise DependencyAuditError(f"Não foi possível ler a resposta da base de advisories: {error}") from error


def component_audit_result(component, advisories):
    return {
        "ecosystem": component["ecosystem"],
        "name": component["name"],
        "version": component["version"],
        "version_spec": component["version_spec"],
        "purl": package_url(component),
        "scopes": component["scopes"],
        "sources": component["sources"],
        "advisories": advisories,
    }


def normalize_advisory(vulnerability):
    database_specific = vulnerability.get("database_specific", {}) or {}
    ecosystem_specific = vulnerability.get("ecosystem_specific", {}) or {}
    raw_severity = database_specific.get("severity") or ecosystem_specific.get("severity") or ""
    severity = SEVERITY_ALIASES.get(str(raw_severity).upper(), "UNKNOWN")
    advisory_id = vulnerability.get("id", "OSV-UNKNOWN")
    summary = (vulnerability.get("summary") or vulnerability.get("details") or "Sem resumo publicado.").strip()
    return {
        "id": advisory_id,
        "aliases": sorted(vulnerability.get("aliases", [])),
        "severity": severity,
        "summary": summary[:500],
        "published": vulnerability.get("published", ""),
        "modified": vulnerability.get("modified", ""),
        "url": f"https://osv.dev/vulnerability/{advisory_id}",
    }


def render_dependency_audit_html(audit):
    summary = audit["summary"]
    rows = []
    for component in audit["components"]:
        for advisory in component["advisories"]:
            aliases = ", ".join(advisory["aliases"]) or "-"
            rows.append(
                "<tr>"
                f"<td>{escape(component['name'])}</td>"
                f"<td>{escape(component['version'])}</td>"
                f"<td><a href=\"{escape(advisory['url'], quote=True)}\" target=\"_blank\" rel=\"noreferrer\">{escape(advisory['id'])}</a><br><small>{escape(aliases)}</small></td>"
                f"<td class=\"severity-{escape(advisory['severity'].lower())}\">{escape(advisory['severity'])}</td>"
                f"<td>{escape(advisory['summary'])}</td>"
                "</tr>"
            )
    table_rows = "\n".join(rows) or "<tr><td colspan=\"5\">Nenhum advisory retornado para as versoes exatas consultadas.</td></tr>"
    return f"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Hermes - Auditoria de Dependências</title>
  <style>
    :root {{ color-scheme: light; --ink:#172033; --muted:#5c6b7d; --line:#d9e2ec; --panel:#fff; --bg:#f4f7fb; --brand:#176b87; --critical:#8f1d1d; --high:#c2410c; --medium:#b7791f; --low:#16794c; }}
    * {{ box-sizing:border-box; }} body {{ margin:0; background:var(--bg); color:var(--ink); font:15px/1.5 Inter,system-ui,sans-serif; }}
    header {{ padding:30px max(24px,calc((100vw - 1120px)/2)); background:#102332; color:#fff; }} h1 {{ margin:0; font-size:28px; }} header p {{ margin:7px 0 0; color:#c9d7df; }}
    main {{ width:min(1120px,calc(100% - 32px)); margin:24px auto 42px; }} .cards {{ display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; }}
    .card, .panel {{ background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:16px; }} .card span {{ color:var(--muted); font-size:12px; text-transform:uppercase; }} .card strong {{ display:block; margin-top:7px; font-size:28px; }}
    .panel {{ margin-top:18px; overflow:auto; }} h2 {{ margin:0 0 12px; font-size:18px; }} table {{ width:100%; border-collapse:collapse; min-width:760px; }} th,td {{ text-align:left; vertical-align:top; padding:11px; border-bottom:1px solid var(--line); }} th {{ color:var(--muted); font-size:12px; text-transform:uppercase; }} small {{ color:var(--muted); }} a {{ color:var(--brand); }} .severity-critical {{ color:var(--critical); font-weight:800; }} .severity-high {{ color:var(--high); font-weight:800; }} .severity-medium {{ color:var(--medium); font-weight:800; }} .severity-low {{ color:var(--low); font-weight:800; }}
    @media (max-width:720px) {{ .cards {{ grid-template-columns:repeat(2,minmax(0,1fr)); }} }}
  </style>
</head>
<body>
  <header><h1>Hermes - Auditoria de Dependências</h1><p>Consulta opt-in de versões exatas na base OSV. Código-fonte não é enviado.</p></header>
  <main>
    <section class="cards">
      <article class="card"><span>Componentes encontrados</span><strong>{summary['components_discovered']}</strong></article>
      <article class="card"><span>Componentes consultados</span><strong>{summary['components_checked']}</strong></article>
      <article class="card"><span>Componentes afetados</span><strong>{summary['components_affected']}</strong></article>
      <article class="card"><span>Advisories encontrados</span><strong>{summary['advisories_found']}</strong></article>
    </section>
    <section class="panel"><h2>Advisories</h2><table><thead><tr><th>Dependência</th><th>Versão</th><th>Advisory</th><th>Severidade</th><th>Resumo</th></tr></thead><tbody>{table_rows}</tbody></table></section>
    <section class="panel"><h2>Escopo</h2><p>Fonte: <a href="https://osv.dev/" target="_blank" rel="noreferrer">OSV</a>. Gerado em {escape(audit['generated_at'])}. Componentes sem versão exata são listados no JSON como ignorados para evitar conclusões imprecisas.</p></section>
  </main>
</body>
</html>
"""


def chunked(items, size):
    for index in range(0, len(items), size):
        yield items[index:index + size]


def utc_timestamp():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
