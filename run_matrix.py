#!/usr/bin/env python3
"""
Detection lab matrix runner:
  terraform apply -> run cspm-scanner -> compare against expected.json -> terraform destroy

Usage:
  python run_matrix.py fixtures/public-sg
  python run_matrix.py fixtures/public-sg --scanner C:/path/to/cspm-scanner/mini-cspm-scanner
  python run_matrix.py fixtures/public-sg --keep   (skip destroy for debugging)
"""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def run(cmd, cwd=None, check=True):
    print(f"$ {' '.join(str(c) for c in cmd)}")
    result = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if result.stdout:
        print(result.stdout.rstrip())
    if result.stderr:
        print(result.stderr.rstrip(), file=sys.stderr)
    if check and result.returncode != 0:
        raise subprocess.CalledProcessError(result.returncode, cmd)
    return result


def run_scan(scanner_dir, output_file):
    """Run the cspm-scanner main.py and return its findings list."""
    scanner_dir = Path(scanner_dir)
    main_script = scanner_dir / "main.py"
    if not main_script.exists():
        raise FileNotFoundError(f"main.py not found in {scanner_dir}")

    run([sys.executable, str(main_script), "--output", str(output_file)], cwd=scanner_dir)

    with open(output_file) as f:
        report = json.load(f)

    return report.get("findings", [])


def matches(finding, spec):
    if spec.get("check_id") and finding.get("check_id") != spec["check_id"]:
        return False
    if spec.get("severity") and finding.get("severity") != spec["severity"]:
        return False
    if spec.get("title_contains") and spec["title_contains"].lower() not in finding.get("title", "").lower():
        return False
    if spec.get("resource_contains") and spec["resource_contains"].lower() not in finding.get("resource", "").lower():
        return False
    return True


def compare(findings, expected_data):
    print("\n=== Comparing findings against expected.json ===")
    failures = []

    for spec in expected_data.get("expected", []):
        hit = any(matches(f, spec) for f in findings)
        status = "PASS" if hit else "FAIL"
        print(f"  [{status}] expected: {spec}")
        if not hit:
            failures.append(("expected_missing", spec))

    for spec in expected_data.get("forbidden", []):
        hit = any(matches(f, spec) for f in findings)
        status = "FAIL" if hit else "PASS"
        print(f"  [{status}] forbidden: {spec}")
        if hit:
            failures.append(("forbidden_present", spec))

    return failures


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("fixture", help="Path to fixture folder, e.g. fixtures/public-sg")
    parser.add_argument(
        "--scanner",
        default=r"C:\Users\lousyscript\Desktop\AWS\cspm-scanner\mini-cspm",
        help="Path to cspm-scanner folder containing main.py",
    )
    parser.add_argument("--keep", action="store_true", help="Skip terraform destroy")
    parser.add_argument("--region", default="eu-north-1")
    args = parser.parse_args()

    fixture_dir = Path(args.fixture).resolve()
    fixture_name = fixture_dir.name
    tf_dir = Path("terraform/fixtures") / fixture_name
    expected_file = fixture_dir / "expected.json"

    if not tf_dir.exists():
        print(f"ERROR: terraform fixture dir not found: {tf_dir}", file=sys.stderr)
        sys.exit(1)
    if not expected_file.exists():
        print(f"ERROR: expected.json not found: {expected_file}", file=sys.stderr)
        sys.exit(1)

    expected_data = json.loads(expected_file.read_text())
    failures = []

    with tempfile.TemporaryDirectory() as tmpdir:
        scan_output = Path(tmpdir) / f"scan-{fixture_name}.json"

        try:
            print("\n=== 1. terraform apply ===")
            run(["terraform", "init", "-input=false"], cwd=tf_dir)
            run(["terraform", "apply", "-auto-approve", "-input=false"], cwd=tf_dir)

            print("\n=== 2. running cspm-scanner ===")
            findings = run_scan(args.scanner, scan_output)
            print(f"Scanner returned {len(findings)} finding(s)")

            print("\n=== 3. compare ===")
            failures = compare(findings, expected_data)

        except Exception as e:
            print(f"\nERROR during run: {e}", file=sys.stderr)
            failures.append(("exception", str(e)))

        finally:
            if not args.keep:
                print("\n=== 4. terraform destroy ===")
                try:
                    run(["terraform", "destroy", "-auto-approve", "-input=false"], cwd=tf_dir)
                except Exception as e:
                    print(f"WARNING: destroy failed: {e}", file=sys.stderr)
                    failures.append(("destroy_failed", str(e)))
            else:
                print("\n=== 4. skipping destroy (--keep) ===")

    print("\n=== RESULT ===")
    if failures:
        print(f"FAIL ({len(failures)} issue(s))")
        for kind, spec in failures:
            print(f"  - {kind}: {spec}")
        sys.exit(1)
    else:
        print("PASS")
        sys.exit(0)


if __name__ == "__main__":
    main()