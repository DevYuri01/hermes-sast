import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    try:
        import tomli as tomllib
    except ModuleNotFoundError:
        tomllib = None


MANIFEST_NAMES = {"requirements.txt", "pyproject.toml", "package.json", "package-lock.json", "poetry.lock"}
IGNORED_DIRECTORIES = {".git", "__pycache__", "node_modules", "venv", "env", ".venv", "dist", "build"}
PYTHON_REQUIREMENT_PATTERN = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$")
NPM_EXACT_VERSION_PATTERN = re.compile(r"^\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9_.-]+)?$")


def collect_dependency_inventory(target_path):
    """Collect declared and lockfile dependencies without network access."""
    root = Path(target_path).resolve()
    manifest_paths = find_manifests(root)
    components = {}
    component_keys_by_name = {}
    errors = []

    for manifest_path in manifest_paths:
        try:
            for component in parse_manifest(manifest_path):
                add_component(components, component_keys_by_name, component, manifest_path, root)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            errors.append({"manifest": relative_path(manifest_path, root), "error": str(error)})

    component_list = [
        {
            "ecosystem": component["ecosystem"],
            "name": component["name"],
            "version": component["version"],
            "version_spec": component["version_spec"],
            "scopes": sorted(component["scopes"]),
            "sources": sorted(component["sources"]),
        }
        for component in sorted(
            components.values(),
            key=lambda item: (item["ecosystem"], item["name"].lower(), item["version"]),
        )
    ]
    ecosystems = dict(sorted(Counter(component["ecosystem"] for component in component_list).items()))
    return {
        "root": str(root),
        "manifests": [relative_path(path, root) for path in manifest_paths],
        "components": component_list,
        "summary": {
            "component_count": len(component_list),
            "manifest_count": len(manifest_paths),
            "ecosystems": ecosystems,
            "unresolved_versions": sum(1 for component in component_list if not component["version"]),
        },
        "errors": errors,
    }


def find_manifests(target_path):
    if target_path.is_file():
        return [target_path] if target_path.name.lower() in MANIFEST_NAMES else []
    if not target_path.is_dir():
        return []

    manifests = []
    for path in target_path.rglob("*"):
        if any(part in IGNORED_DIRECTORIES for part in path.parts):
            continue
        if path.is_file() and path.name.lower() in MANIFEST_NAMES:
            manifests.append(path)
    return sorted(manifests, key=lambda path: str(path).lower())


def parse_manifest(path):
    name = path.name.lower()
    if name == "requirements.txt":
        return parse_requirements(path)
    if name == "pyproject.toml":
        return parse_pyproject(path)
    if name == "package.json":
        return parse_package_json(path)
    if name == "package-lock.json":
        return parse_package_lock(path)
    if name == "poetry.lock":
        return parse_poetry_lock(path)
    return []


def parse_requirements(path):
    components = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", ".")):
            continue
        component = python_component_from_requirement(line, scope="runtime")
        if component:
            components.append(component)
    return components


def parse_pyproject(path):
    if tomllib is None:
        raise ValueError("Python 3.11+ ou tomli e necessario para ler pyproject.toml.")

    document = tomllib.loads(path.read_text(encoding="utf-8"))
    project = document.get("project", {})
    components = []
    for requirement in project.get("dependencies", []):
        component = python_component_from_requirement(str(requirement), scope="runtime")
        if component:
            components.append(component)
    for group, requirements in project.get("optional-dependencies", {}).items():
        for requirement in requirements:
            component = python_component_from_requirement(str(requirement), scope=f"optional:{group}")
            if component:
                components.append(component)
    return components


def parse_poetry_lock(path):
    if tomllib is None:
        raise ValueError("Python 3.11+ ou tomli e necessario para ler poetry.lock.")

    document = tomllib.loads(path.read_text(encoding="utf-8"))
    return [
        component_for("pypi", package.get("name", ""), str(package.get("version", "")), "locked")
        for package in document.get("package", [])
        if package.get("name")
    ]


def parse_package_json(path):
    document = json.loads(path.read_text(encoding="utf-8"))
    components = []
    for section, scope in {
        "dependencies": "runtime",
        "optionalDependencies": "optional",
        "peerDependencies": "peer",
        "devDependencies": "development",
    }.items():
        dependencies = document.get(section, {})
        if not isinstance(dependencies, dict):
            continue
        for name, version in dependencies.items():
            components.append(npm_component(name, str(version), scope))
    return components


def parse_package_lock(path):
    document = json.loads(path.read_text(encoding="utf-8"))
    packages = document.get("packages")
    if isinstance(packages, dict):
        components = []
        for package_path, package in packages.items():
            if not package_path or "node_modules/" not in package_path or not isinstance(package, dict):
                continue
            name = package.get("name") or package_path.rsplit("node_modules/", 1)[-1]
            version = str(package.get("version", ""))
            if name:
                components.append(component_for("npm", name, version, "locked"))
        return components

    components = []
    collect_legacy_lock_dependencies(document.get("dependencies", {}), components)
    return components


def collect_legacy_lock_dependencies(dependencies, components):
    if not isinstance(dependencies, dict):
        return
    for name, package in dependencies.items():
        if not isinstance(package, dict):
            continue
        components.append(component_for("npm", name, str(package.get("version", "")), "locked"))
        collect_legacy_lock_dependencies(package.get("dependencies", {}), components)


def python_component_from_requirement(requirement, scope):
    base_requirement = requirement.split(";", 1)[0].strip()
    match = PYTHON_REQUIREMENT_PATTERN.match(base_requirement)
    if not match:
        return None
    name, version_spec = match.groups()
    if not name:
        return None
    version_spec = version_spec.strip()
    version = version_spec[2:].strip() if version_spec.startswith("==") else ""
    return component_for("pypi", name, version, scope, version_spec=version_spec)


def component_for(ecosystem, name, version, scope, version_spec=""):
    return {
        "ecosystem": ecosystem,
        "name": name.strip(),
        "version": version.strip(),
        "version_spec": version_spec.strip(),
        "scopes": {scope},
        "sources": set(),
    }


def npm_component(name, version, scope):
    normalized_version = version.strip()
    if NPM_EXACT_VERSION_PATTERN.match(normalized_version):
        return component_for("npm", name, normalized_version, scope)
    return component_for("npm", name, "", scope, version_spec=normalized_version)


def add_component(components, component_keys_by_name, component, manifest_path, root):
    if not component or not component["name"]:
        return
    source = relative_path(manifest_path, root)
    ecosystem = component["ecosystem"]
    normalized_name = component["name"].lower()
    key = (ecosystem, normalized_name, component["version"] or component["version_spec"])
    identity = (ecosystem, normalized_name)
    same_component_keys = component_keys_by_name.setdefault(identity, set())
    current = components.get(key)

    if current is None and component["version"]:
        unresolved_key = next((existing_key for existing_key in same_component_keys if not components[existing_key]["version"]), None)
        if unresolved_key:
            current = components.pop(unresolved_key)
            same_component_keys.remove(unresolved_key)
            current["version"] = component["version"]
            key = (ecosystem, normalized_name, component["version"])
            components[key] = current
            same_component_keys.add(key)
    elif current is None and not component["version"]:
        resolved_key = next((existing_key for existing_key in same_component_keys if components[existing_key]["version"]), None)
        if resolved_key:
            current = components[resolved_key]

    if current is None:
        current = {
            "ecosystem": ecosystem,
            "name": component["name"],
            "version": component["version"],
            "version_spec": component["version_spec"],
            "scopes": set(),
            "sources": set(),
        }
        components[key] = current
        same_component_keys.add(key)
    if component["version_spec"] and not current["version_spec"]:
        current["version_spec"] = component["version_spec"]
    current["scopes"].update(component["scopes"])
    current["sources"].add(source)


def build_cyclonedx_bom(inventory, project_name=""):
    root_name = project_name or Path(inventory.get("root", "hermes-project")).name or "hermes-project"
    components = []
    for component in inventory.get("components", []):
        purl = package_url(component)
        entry = {
            "type": "library",
            "bom-ref": purl,
            "name": component["name"],
            "purl": purl,
            "properties": [
                {"name": "hermes:ecosystem", "value": component["ecosystem"]},
                {"name": "hermes:scopes", "value": ",".join(sorted(component["scopes"]))},
                {"name": "hermes:sources", "value": ",".join(sorted(component["sources"]))},
            ],
        }
        if component["version"]:
            entry["version"] = component["version"]
        if component["version_spec"] and component["version_spec"] != f"=={component['version']}":
            entry["properties"].append({"name": "hermes:version_spec", "value": component["version_spec"]})
        components.append(entry)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [{"type": "application", "name": "Hermes SAST", "version": "0.3.0"}]},
            "component": {"type": "application", "name": root_name},
        },
        "components": components,
        "properties": [
            {"name": "hermes:manifest_count", "value": str(inventory.get("summary", {}).get("manifest_count", 0))},
            {"name": "hermes:inventory_errors", "value": str(len(inventory.get("errors", [])))},
        ],
    }


def package_url(component):
    name = quote(component["name"], safe="@._-")
    version = quote(component["version"], safe="._-")
    suffix = f"@{version}" if version else ""
    return f"pkg:{component['ecosystem']}/{name}{suffix}"


def relative_path(path, root):
    try:
        return str(path.resolve().relative_to(root))
    except ValueError:
        return str(path.resolve())
