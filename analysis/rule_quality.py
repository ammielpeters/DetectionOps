import json
from pathlib import Path

import yaml


RULES_DIR = Path("rules")
REPORTS_DIR = Path("reports")
OUTPUT_FILE = REPORTS_DIR / "rule_quality.json"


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


def load_rules():
    rules = []

    for rule_path in RULES_DIR.rglob("*.yml"):

        try:
            with open(
                rule_path,
                "r",
                encoding="utf-8"
            ) as file:
                rule = yaml.safe_load(file)

            if isinstance(rule, dict):
                rules.append(
                    (rule_path, rule)
                )

        except Exception:
            continue

    return rules


def analyze_rule(rule_path, rule):

    score = 0
    maximum_score = 10
    issues = []
    strengths = []

    # --------------------------------------------------
    # 1. Required metadata
    # --------------------------------------------------

    missing_fields = [
        field
        for field in REQUIRED_FIELDS
        if field not in rule
    ]

    if not missing_fields:
        score += 2
        strengths.append(
            "All required Sigma metadata fields are present."
        )
    else:
        issues.append(
            "Missing fields: "
            + ", ".join(missing_fields)
        )

    # --------------------------------------------------
    # 2. Description
    # --------------------------------------------------

    description = rule.get("description", "")

    if isinstance(description, str) and len(
        description.strip()
    ) >= 20:

        score += 1
        strengths.append(
            "Rule contains a meaningful description."
        )

    else:
        issues.append(
            "Description is missing or too short."
        )

    # --------------------------------------------------
    # 3. Detection logic
    # --------------------------------------------------

    detection = rule.get("detection")

    if isinstance(detection, dict):

        condition = detection.get("condition")

        if condition and len(detection) >= 2:

            score += 2

            strengths.append(
                "Detection logic contains a selection and condition."
            )

        else:

            issues.append(
                "Detection logic is incomplete."
            )

    else:

        issues.append(
            "Detection section is missing or invalid."
        )

    # --------------------------------------------------
    # 4. False positives
    # --------------------------------------------------

    falsepositives = rule.get(
        "falsepositives"
    )

    if (
        isinstance(falsepositives, list)
        and len(falsepositives) > 0
    ):

        score += 1

        strengths.append(
            "False-positive guidance is documented."
        )

    else:

        issues.append(
            "False-positive guidance is missing."
        )

    # --------------------------------------------------
    # 5. Severity
    # --------------------------------------------------

    level = rule.get("level")

    if level in {
        "informational",
        "low",
        "medium",
        "high",
        "critical",
    }:

        score += 1

        strengths.append(
            "Valid severity level is defined."
        )

    else:

        issues.append(
            "Severity level is missing or invalid."
        )

    # --------------------------------------------------
    # 6. ATT&CK mapping
    # --------------------------------------------------

    tags = rule.get("tags", [])

    attack_tags = [
        tag
        for tag in tags
        if str(tag).lower().startswith(
            "attack."
        )
    ]

    if attack_tags:

        score += 1

        strengths.append(
            "MITRE ATT&CK mapping is present."
        )

    else:

        issues.append(
            "No MITRE ATT&CK mapping found."
        )

    # --------------------------------------------------
    # 7. Author
    # --------------------------------------------------

    author = rule.get("author")

    if isinstance(author, str) and author.strip():

        score += 1

        strengths.append(
            "Rule author is defined."
        )

    else:

        issues.append(
            "Rule author is missing."
        )

    # --------------------------------------------------
    # 8. Rule status
    # --------------------------------------------------

    status = rule.get("status")

    if status in {
        "experimental",
        "test",
        "stable",
        "deprecated",
        "unsupported",
    }:

        score += 1

        strengths.append(
            "Valid rule lifecycle status is defined."
        )

    else:

        issues.append(
            "Rule lifecycle status is invalid."
        )

    # --------------------------------------------------
    # Quality classification
    # --------------------------------------------------

    percentage = (
        score / maximum_score
    ) * 100

    if percentage >= 80:

        quality = "HIGH"

    elif percentage >= 60:

        quality = "MEDIUM"

    else:

        quality = "LOW"

    return {
        "rule": str(rule_path),
        "title": rule.get("title"),
        "score": score,
        "maximum_score": maximum_score,
        "quality": quality,
        "strengths": strengths,
        "issues": issues,
    }


def save_report(results):

    REPORTS_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    report = {
        "rules_analyzed": len(results),
        "results": results,
    }

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4
        )


def main():

    print("=" * 60)
    print(
        "DetectionOps - Rule Quality Analysis"
    )
    print("=" * 60)

    rules = load_rules()

    print(
        f"\nRules discovered: {len(rules)}"
    )

    results = []

    for rule_path, rule in rules:

        print(
            f"\nAnalyzing: {rule_path}"
        )

        result = analyze_rule(
            rule_path,
            rule
        )

        results.append(result)

        print(
            f"Score: {result['score']}/"
            f"{result['maximum_score']}"
        )

        print(
            f"Quality: {result['quality']}"
        )

    save_report(results)

    print("\n" + "-" * 60)

    print(
        f"Quality report: {OUTPUT_FILE}"
    )

    print(
        "\nRule quality analysis completed."
    )


if __name__ == "__main__":
    main()
