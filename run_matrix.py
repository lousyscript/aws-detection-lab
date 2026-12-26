#!/usr/bin/env python3
"""
Detection lab matrix runner:
  terraform apply -> run cspm-scanner -> compare against expected.json -> terraform destroy

Usage:
  python run_matrix.py fixtures/public-sg
  python run_matrix.py fixtures
  python run_matrix.py fixtures --scanner C:/path/to/cspm-scanner/mini-cspm
  python run_matrix.py fixtures/public-sg --keep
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


def run_fixture(fixture_dir, scanner, keep, region):
    """Run one fixture end-to-end. Returns (passed: bool, failures: list)."""
    fixture_name = fixture_dir.name
    tf_dir = Path("terraform/fixtures") / fixture_name
    expected_file = fixture_dir / "expected.json"

    if not tf_dir.exists():
        print(f"ERROR: terraform fixture dir not found: {tf_dir}", file=sys.stderr)
        return False, [("missing_tf_dir", str(tf_dir))]
    if not expected_file.exists():
        print(f"ERROR: expected.json not found: {expected_file}", file=sys.stderr)
        return False, [("missing_expected", str(expected_file))]

    expected_data = json.loads(expected_file.read_text())
    failures = []

    with tempfile.TemporaryDirectory() as tmpdir:
        scan_output = Path(tmpdir) / f"scan-{fixture_name}.json"

        try:
            print("\n=== 1. terraform apply ===")
            run(["terraform", "init", "-input=false"], cwd=tf_dir)
            run(["terraform", "apply", "-auto-approve", "-input=false"], cwd=tf_dir)

            print("\n=== 2. running cspm-scanner ===")
            findings = run_scan(scanner, scan_output)
            print(f"Scanner returned {len(findings)} finding(s)")

            print("\n=== 3. compare ===")
            failures = compare(findings, expected_data)

        except Exception as e:
            print(f"\nERROR during run: {e}", file=sys.stderr)
            failures.append(("exception", str(e)))

        finally:
            if not keep:
                print("\n=== 4. terraform destroy ===")
                try:
                    run(["terraform", "destroy", "-auto-approve", "-input=false"], cwd=tf_dir)
                except Exception as e:
                    print(f"WARNING: destroy failed: {e}", file=sys.stderr)
                    failures.append(("destroy_failed", str(e)))
            else:
                print("\n=== 4. skipping destroy (--keep) ===")

    return len(failures) == 0, failures


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("fixture", help="Fixture folder (fixtures/public-sg) or parent folder (fixtures)")
    parser.add_argument(
        "--scanner",
        default=r"C:\Users\lousyscript\Desktop\AWS\cspm-scanner\mini-cspm",
        help="Path to cspm-scanner folder containing main.py",
    )
    parser.add_argument("--keep", action="store_true", help="Skip terraform destroy")
    parser.add_argument("--region", default="eu-north-1")
    args = parser.parse_args()

    target = Path(args.fixture).resolve()
    if not target.exists():
        print(f"ERROR: path not found: {target}", file=sys.stderr)
        sys.exit(1)

    if (target / "expected.json").exists():
        fixture_dirs = [target]
    else:
        fixture_dirs = sorted(
            d for d in target.iterdir() if d.is_dir() and (d / "expected.json").exists()
        )
        if not fixture_dirs:
            print(f"ERROR: no fixtures with expected.json found in {target}", file=sys.stderr)
            sys.exit(1)

    results = []
    for fixture_dir in fixture_dirs:
        print(f"\n{'=' * 60}\nFIXTURE: {fixture_dir.name}\n{'=' * 60}")
        passed, failures = run_fixture(fixture_dir, args.scanner, args.keep, args.region)
        results.append((fixture_dir.name, passed, failures))

    print("\n=== MATRIX SUMMARY ===")
    any_failed = False
    for name, passed, failures in results:
        status = "PASS" if passed else "FAIL"
        print(f"  {name:<20} {status}")
        if not passed:
            any_failed = True
            for kind, spec in failures:
                print(f"      - {kind}: {spec}")

    print(f"\nOverall: {'FAIL' if any_failed else 'PASS'}")
    sys.exit(1 if any_failed else 0)


if __name__ == "__main__":
    main()