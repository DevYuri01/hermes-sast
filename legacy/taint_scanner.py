import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(PROJECT_ROOT))

from hermes_engine import save_report
from scanners.python_scanner import scan_python_file


scan_file = scan_python_file


if __name__ == "__main__":
    target_file = PROJECT_ROOT / "test_app.py"
    findings = scan_python_file(target_file)
    report_path = save_report(findings)

    for finding in findings:
        print(finding.to_dict())

    print(f"\nRelatorio salvo em: {report_path}")
