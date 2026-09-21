import json
import subprocess
import sys
from pathlib import Path

import yaml


PROJECT_ROOT = Path(".")
REPORTS_DIR = Path("reports")


def load_test_case(test_case_path):
    with open(test_case_path, "r", encoding="utf-8") as file:
        return yaml.safe_load(file)


def run_detection(rule_path):
    command = [
        sys.executable,
        "testing/detection_engine.py",
        str(rule_path),
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        print("Detection engine failed.")
        print(result.stderr)
        sys.exit(1)

    return result.stdout


def load_detection_report(rule_path):
    report_name = (
        f"{Path(rule_path).stem}_detection.json"
    )

    report_path = REPORTS_DIR / report_name

    if not report_path.exists():
        raise FileNotFoundError(
            f"Detection report not found: {report_path}"
        )

    with open(
        report_path,
        "r",
        encoding="utf-8",
    ) as file:
        return json.load(file)


def evaluate_test(test_case, detection_report):
    expected_detection = test_case[
        "ground_truth"
    ]["expected_detection"]

    actual_detection = (
        detection_report["detection_matches"] > 0
    )

    passed = (
        expected_detection == actual_detection
    )

    return {
        "test_id": test_case["test_id"],
        "test_name": test_case["name"],
        "expected_detection": expected_detection,
        "actual_detection": actual_detection,
        "detection_matches": detection_report[
            "detection_matches"
        ],
        "events_analyzed": detection_report[
            "events_analyzed"
        ],
        "result": "PASS" if passed else "FAIL",
    }


def save_test_result(result):
    REPORTS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    output_path = (
        REPORTS_DIR /
        f"{result['test_id']}_test_result.json"
    )

    with open(
        output_path,
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            result,
            file,
            indent=4,
        )

    return output_path


def main():

    if len(sys.argv) != 2:
        print(
            "Usage: python attacks/test_runner.py "
            "<test_case>"
        )
        sys.exit(1)

    test_case_path = Path(sys.argv[1])

    if not test_case_path.exists():
        print(
            f"Test case not found: {test_case_path}"
        )
        sys.exit(1)

    print("=" * 60)
    print("DetectionOps - Detection Test Runner")
    print("=" * 60)

    print(f"\nTest case: {test_case_path}")

    test_case = load_test_case(
        test_case_path
    )

    rule_path = Path(
        test_case["detection_rule"]["path"]
    )

    print(
        f"Detection rule: {rule_path}"
    )

    print(
        f"Expected detection: "
        f"{test_case['ground_truth']['expected_detection']}"
    )

    print("\nRunning detection engine...")

    run_detection(rule_path)

    detection_report = load_detection_report(
        rule_path
    )

    result = evaluate_test(
        test_case,
        detection_report,
    )

    print("\n" + "-" * 60)
    print("TEST RESULT")
    print("-" * 60)

    print(
        f"Test ID: {result['test_id']}"
    )

    print(
        f"Events analyzed: "
        f"{result['events_analyzed']}"
    )

    print(
        f"Detection matches: "
        f"{result['detection_matches']}"
    )

    print(
        f"Expected detection: "
        f"{result['expected_detection']}"
    )

    print(
        f"Actual detection: "
        f"{result['actual_detection']}"
    )

    print(
        f"RESULT: {result['result']}"
    )

    output_path = save_test_result(
        result
    )

    print(
        f"\nTest result report: {output_path}"
    )


if __name__ == "__main__":
    main()
