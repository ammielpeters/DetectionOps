import sys
import json
import re
from pathlib import Path

import yaml


REQUIRED_FIELDS = [
    "title",
    "id",
    "status",
    "description",
    "author",
    "logsource",
    "detection",
    "level",
]


VALID_STATUSES = {
    "experimental",
    "test",
    "stable",
    "deprecated",
    "unsupported",
}


VALID_LEVELS = {
    "informational",
    "low",
    "medium",
    "high",
    "critical",
}


UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}$"
)


def validate_rule(rule_path):
    result = {
        "rule": str(rule_path),
        "yaml_syntax": "FAIL",
        "required_fields": "FAIL",
        "metadata": "FAIL",
        "detection_structure": "FAIL",
        "duplicate_id": "FAIL",
        "overall_result": "FAIL",
        "errors": [],
    }

    print("=" * 60)
    print("DetectionOps - Sigma Rule Validator")
    print("=" * 60)
    print(f"\nRule: {rule_path}\n")

    path = Path(rule_path)

    # ---------------------------------------------------------
    # 1. File existence
    # ---------------------------------------------------------
    if not path.exists():
        result["errors"].append("Rule file does not exist.")
        print("OVERALL RESULT: FAIL")
        print("Reason: Rule file does not exist.")
        return result

    # ---------------------------------------------------------
    # 2. YAML syntax
    # ---------------------------------------------------------
    try:
        with open(path, "r", encoding="utf-8") as file:
            rule = yaml.safe_load(file)

        result["yaml_syntax"] = "PASS"
        print("YAML Syntax: PASS")

    except yaml.YAMLError as error:
        result["errors"].append(f"Invalid YAML: {error}")
        print("YAML Syntax: FAIL")
        print(f"Reason: {error}")
        return result

    # ---------------------------------------------------------
    # 3. Rule structure
    # ---------------------------------------------------------
    if not isinstance(rule, dict):
        result["errors"].append("Rule must be a YAML mapping.")
        print("Rule Structure: FAIL")
        print("Reason: Rule must contain key-value fields.")
        return result

    print("Rule Structure: PASS")

    # ---------------------------------------------------------
    # 4. Required fields
    # ---------------------------------------------------------
    missing_fields = [
        field for field in REQUIRED_FIELDS
        if field not in rule
    ]

    if missing_fields:
        result["errors"].append(
            "Missing required fields: " + ", ".join(missing_fields)
        )

        print("Required Fields: FAIL")
        print("Missing:", ", ".join(missing_fields))
    else:
        result["required_fields"] = "PASS"
        print("Required Fields: PASS")

    # ---------------------------------------------------------
    # 5. Metadata validation
    # ---------------------------------------------------------
    metadata_errors = []

    rule_id = rule.get("id")
    status = rule.get("status")
    level = rule.get("level")

    if rule_id and not UUID_PATTERN.match(str(rule_id)):
        metadata_errors.append("Rule ID is not a valid UUID.")

    if status and status not in VALID_STATUSES:
        metadata_errors.append(
            f"Invalid status: {status}"
        )

    if level and level not in VALID_LEVELS:
        metadata_errors.append(
            f"Invalid severity level: {level}"
        )

    if not isinstance(rule.get("title"), str) or not rule.get("title").strip():
        metadata_errors.append("Title is empty.")

    if not isinstance(rule.get("description"), str) or not rule.get("description").strip():
        metadata_errors.append("Description is empty.")

    if not isinstance(rule.get("author"), str) or not rule.get("author").strip():
        metadata_errors.append("Author is empty.")

    if metadata_errors:
        result["errors"].extend(metadata_errors)

        print("Metadata: FAIL")

        for error in metadata_errors:
            print(" -", error)
    else:
        result["metadata"] = "PASS"
        print("Metadata: PASS")

    # ---------------------------------------------------------
    # 6. Detection structure
    # ---------------------------------------------------------
    detection = rule.get("detection")

    detection_errors = []

    if not isinstance(detection, dict):
        detection_errors.append(
            "Detection section must be a mapping."
        )
    else:
        if "condition" not in detection:
            detection_errors.append(
                "Detection section is missing condition."
            )

        if len(detection) < 2:
            detection_errors.append(
                "Detection section should contain detection logic and condition."
            )

    if detection_errors:
        result["errors"].extend(detection_errors)

        print("Detection Structure: FAIL")

        for error in detection_errors:
            print(" -", error)
    else:
        result["detection_structure"] = "PASS"
        print("Detection Structure: PASS")

    # ---------------------------------------------------------
    # 7. Duplicate ID check
    # ---------------------------------------------------------
    duplicate_files = []

    if rule_id:
        rules_root = Path("rules")

        if rules_root.exists():
            for other_file in rules_root.rglob("*.yml"):
                if other_file.resolve() == path.resolve():
                    continue

                try:
                    with open(other_file, "r", encoding="utf-8") as file:
                        other_rule = yaml.safe_load(file)

                    if (
                        isinstance(other_rule, dict)
                        and other_rule.get("id") == rule_id
                    ):
                        duplicate_files.append(str(other_file))

                except Exception:
                    continue

    if duplicate_files:
        result["errors"].append(
            "Duplicate rule ID found in: "
            + ", ".join(duplicate_files)
        )

        print("Duplicate ID: FAIL")

        for file in duplicate_files:
            print(" -", file)
    else:
        result["duplicate_id"] = "PASS"
        print("Duplicate ID: PASS")

    # ---------------------------------------------------------
    # 8. Overall result
    # ---------------------------------------------------------
    checks = [
        result["yaml_syntax"],
        result["required_fields"],
        result["metadata"],
        result["detection_structure"],
        result["duplicate_id"],
    ]

    if all(check == "PASS" for check in checks):
        result["overall_result"] = "PASS"
    else:
        result["overall_result"] = "FAIL"

    print("\n" + "-" * 60)
    print(f"OVERALL RESULT: {result['overall_result']}")
    print("-" * 60)

    return result


def save_report(result):
    reports_dir = Path("reports")
    reports_dir.mkdir(exist_ok=True)

    rule_name = Path(result["rule"]).stem

    report_path = reports_dir / f"{rule_name}_validation.json"

    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(result, file, indent=4)

    print(f"\nValidation report: {report_path}")


if __name__ == "__main__":

    if len(sys.argv) != 2:
        print(
            "Usage: python validator/validator.py "
            "<rule_path>"
        )
        sys.exit(1)

    rule_path = sys.argv[1]

    validation_result = validate_rule(rule_path)

    save_report(validation_result)

    if validation_result["overall_result"] == "FAIL":
        sys.exit(1)
