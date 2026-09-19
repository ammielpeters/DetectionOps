import yaml
from pathlib import Path


REQUIRED_FIELDS = [
    "title",
    "id",
    "status",
    "logsource",
    "detection"
]


def validate_rule(rule_path):
    print("=" * 50)
    print("DetectionOps - Sigma Rule Validator")
    print("=" * 50)

    print(f"\nRule: {rule_path}")

    # Check whether the file exists
    path = Path(rule_path)

    if not path.exists():
        print("RESULT: FAIL")
        print("Reason: Rule file does not exist.")
        return False

    # Check YAML syntax
    try:
        with open(path, "r", encoding="utf-8") as file:
            rule = yaml.safe_load(file)

        print("YAML Syntax: PASS")

    except yaml.YAMLError as error:
        print("YAML Syntax: FAIL")
        print(f"Reason: {error}")
        return False

    # Check that YAML contains a dictionary
    if not isinstance(rule, dict):
        print("Rule Structure: FAIL")
        print("Reason: Rule must contain YAML key-value fields.")
        return False

    print("Rule Structure: PASS")

    # Check required fields
    missing_fields = []

    for field in REQUIRED_FIELDS:
        if field not in rule:
            missing_fields.append(field)

    if missing_fields:
        print("Required Fields: FAIL")
        print("Missing:", ", ".join(missing_fields))
        return False

    print("Required Fields: PASS")

    # Check detection section
    detection = rule.get("detection")

    if not isinstance(detection, dict):
        print("Detection Structure: FAIL")
        print("Reason: Detection section must be a mapping.")
        return False

    if "condition" not in detection:
        print("Detection Structure: FAIL")
        print("Reason: Detection section does not contain a condition.")
        return False

    print("Detection Structure: PASS")

    print("\nOVERALL RESULT: PASS")

    return True


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: python validator/validator.py <rule_path>")
        sys.exit(1)

    rule_path = sys.argv[1]

    validate_rule(rule_path)
