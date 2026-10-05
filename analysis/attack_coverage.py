import json
import re
from pathlib import Path

import yaml


RULES_DIR = Path("rules")
OUTPUT_FILE = Path("reports/attack_coverage.json")


ATTACK_PATTERN = re.compile(
    r"^attack\.([a-z0-9]+(?:\.[0-9]+)?)$",
    re.IGNORECASE
)


def find_sigma_rules():
    return list(RULES_DIR.rglob("*.yml"))


def extract_attack_techniques(rule):
    techniques = []

    tags = rule.get("tags", [])

    if not isinstance(tags, list):
        return techniques

    for tag in tags:
        tag = str(tag).strip()

        match = ATTACK_PATTERN.match(tag)

        if match:
            technique_id = match.group(1).upper()

            if technique_id.startswith("T"):
                techniques.append(technique_id)

    return sorted(set(techniques))


def analyze_rules():
    results = []
    all_techniques = set()

    rule_files = find_sigma_rules()

    for rule_path in rule_files:

        try:
            with open(
                rule_path,
                "r",
                encoding="utf-8"
            ) as file:
                rule = yaml.safe_load(file)

        except Exception as error:
            print(
                f"Skipping {rule_path}: {error}"
            )
            continue

        if not isinstance(rule, dict):
            continue

        techniques = extract_attack_techniques(
            rule
        )

        if techniques:
            all_techniques.update(
                techniques
            )

        results.append({
            "rule": str(rule_path),
            "title": rule.get(
                "title",
                "Unknown"
            ),
            "status": rule.get(
                "status",
                "Unknown"
            ),
            "techniques": techniques
        })

    return results, sorted(all_techniques)


def save_report(results, techniques):

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    report = {
        "project": "DetectionOps",

        "analysis": (
            "MITRE ATT&CK Rule Coverage"
        ),

        "rules_analyzed": len(results),

        "unique_attack_techniques": len(
            techniques
        ),

        "techniques": techniques,

        "rule_coverage": results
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
        "DetectionOps - MITRE ATT&CK Coverage Analysis"
    )
    print("=" * 60)

    results, techniques = analyze_rules()

    print(
        f"\nRules analyzed: {len(results)}"
    )

    print(
        f"Unique ATT&CK techniques: "
        f"{len(techniques)}"
    )

    print("\nRule Coverage")
    print("-" * 60)

    for result in results:

        print(
            f"\nRule: {result['rule']}"
        )

        print(
            f"Title: {result['title']}"
        )

        if result["techniques"]:
            print(
                "ATT&CK: "
                + ", ".join(
                    result["techniques"]
                )
            )
        else:
            print(
                "ATT&CK: None"
            )

    print("\nATT&CK Techniques")
    print("-" * 60)

    for technique in techniques:
        print(
            f"✓ {technique}"
        )

    save_report(
        results,
        techniques
    )

    print(
        f"\nCoverage report: "
        f"{OUTPUT_FILE}"
    )

    print(
        "\nATT&CK coverage analysis completed."
    )


if __name__ == "__main__":
    main()
