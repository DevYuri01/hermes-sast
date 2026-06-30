import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import hermes_cli
from core.dependency_inventory import build_cyclonedx_bom, collect_dependency_inventory
from hermes_engine import scan_directory


class DependencyInventoryTests(unittest.TestCase):

    def test_inventory_consolidates_declared_and_locked_dependencies(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "requirements.txt").write_text(
                "flask==3.0.0\nrequests>=2.31\n",
                encoding="utf-8",
            )
            (root / "pyproject.toml").write_text(
                "[project]\ndependencies = ['pydantic==2.8.0']\n",
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "dependencies": {"react": "^18.3.1"},
                        "devDependencies": {"vite": "^5.4.0"},
                    }
                ),
                encoding="utf-8",
            )
            (root / "package-lock.json").write_text(
                json.dumps(
                    {
                        "lockfileVersion": 3,
                        "packages": {
                            "": {"name": "demo"},
                            "node_modules/react": {"version": "18.3.1"},
                            "node_modules/vite": {"version": "5.4.0"},
                        },
                    }
                ),
                encoding="utf-8",
            )

            inventory = collect_dependency_inventory(root)
            bom = build_cyclonedx_bom(inventory)

        components = {(item["ecosystem"], item["name"]): item for item in inventory["components"]}
        self.assertEqual(inventory["summary"]["manifest_count"], 4)
        self.assertEqual(components[("npm", "react")]["version"], "18.3.1")
        self.assertEqual(components[("pypi", "flask")]["version"], "3.0.0")
        self.assertEqual(inventory["summary"]["ecosystems"], {"npm": 2, "pypi": 3})
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.5")
        self.assertIn("pkg:npm/react@18.3.1", {component["purl"] for component in bom["components"]})

    def test_directory_scan_exposes_dependency_inventory_summary(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
            result = scan_directory(root, use_cache=False)

        inventory = result["metadata"]["dependency_inventory"]
        self.assertEqual(inventory["summary"]["component_count"], 1)
        self.assertEqual(inventory["manifests"], ["requirements.txt"])

    def test_inventory_consolidates_large_manifest_without_duplicate_loss(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            requirements = [f"package-{index}==1.0.0" for index in range(2000)]
            requirements.append("package-1999==1.0.0")
            (root / "requirements.txt").write_text("\n".join(requirements), encoding="utf-8")

            inventory = collect_dependency_inventory(root)

        self.assertEqual(inventory["summary"]["component_count"], 2000)

    def test_sbom_cli_exports_cyclonedx_json(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            output_stem = root / "reports" / "bom"
            output_path = root / "reports" / "bom.json"
            (root / "requirements.txt").write_text("flask==3.0.0\n", encoding="utf-8")
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = hermes_cli.main(["sbom", str(root), "--output", str(output_stem)])

            bom = json.loads(output_path.read_text(encoding="utf-8"))

        self.assertEqual(exit_code, hermes_cli.EXIT_OK)
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertIn(output_path.resolve().as_uri(), stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
