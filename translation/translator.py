import json
import sys
from pathlib import Path

import yaml


REPORTS_DIR = Path("reports")


def load_rule(rule_path):
    with open(
        rule_path,
        "r",
        encoding="utf-8"
    ) as file:
        return yaml.safe_load(file)


def translate_endswith(field, value):
    elastic = f"{field.lower()}:*{value}"

    splunk = f'{field}="*{value}"'

    kql = f'{field} endswith "{value}"'

    return {
        "elastic": elastic,
        "splunk": splunk,
        "sentinel_kql": kql
    }


def translate_selection(selection):
    translations = {
        "elastic": [],
        "splunk": [],
        "sentinel_kql": []
    }

    for expression, expected_value in selection.items():

        if "|" in expression:
            field, operator = expression.split(
                "|", 1
            )
        else:
            field = expression
            operator = "equals"

        if isinstance(expected_value, list):
            values = expected_value
        else:
            values = [expected_value]

        for value in values:

            value = str(value)

            if operator == "endswith":

                result = translate_endswith(
                    field,
                    value
                )

                translations["elastic"].append(
                    result["elastic"]
                )

                translations["splunk"].append(
                    result["splunk"]
                )

                translations["sentinel_kql"].append(
                    result["sentinel_kql"]
                )

            elif operator == "equals":

                translations["elastic"].append(
                    f'{field.lower()}:"{value}"'
                )

                translations["splunk"].append(
                    f'{field}="{value}"'
                )

                translations["sentinel_kql"].append(
                    f'{field} == "{value}"'
                )

            elif operator == "contains":

                translations["elastic"].append(
                    f'{field.lower()}:*{value}*'
                )

                translations["splunk"].append(
                    f'{field}="*{value}*"'
                )

                translations["sentinel_kql"].append(
                    f'{field} contains "{value}"'
                )

    return translations


def translate_rule(rule_path):

    rule = load_rule(rule_path)

    detection = rule.get(
        "detection",
        {}
    )

    condition = detection.get(
        "condition"
    )

    if not condition:
        raise ValueError(
            "Sigma rule has no detection condition."
        )

    selection = detection.get(
        condition
    )

    if not isinstance(selection, dict):
        raise ValueError(
            f"Detection selection '{condition}' "
            "was not found."
        )

    translations = translate_selection(
        selection
    )

    return {
        "rule": str(rule_path),
        "title": rule.get("title"),
        "condition": condition,
        "translations": translations
    }


def save_report(result):

    REPORTS_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    rule_name = Path(
        result["rule"]
    ).stem

    output_file = (
        REPORTS_DIR /
        f"{rule_name}_translation.json"
    )

    with open(
        output_file,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            result,
            file,
            indent=4
        )

    return output_file


def main():

    if len(sys.argv) != 2:

        print(
            "Usage: python3 "
            "translation/translator.py "
            "<sigma_rule>"
        )

        sys.exit(1)

    rule_path = Path(
        sys.argv[1]
    )

    if not rule_path.exists():

        print(
            f"Rule not found: {rule_path}"
        )

        sys.exit(1)

    print("=" * 60)
    print(
        "DetectionOps - Sigma Translation Engine"
    )
    print("=" * 60)

    print(
        f"\nRule: {rule_path}"
    )

    try:

        result = translate_rule(
            rule_path
        )

    except Exception as error:

        print(
            f"\nTranslation failed: {error}"
        )

        sys.exit(1)

    print(
        f"\nRule title: {result['title']}"
    )

    print(
        f"Condition: {result['condition']}"
    )

    print("\n" + "-" * 60)
    print("ELASTIC QUERY")
    print("-" * 60)

    for query in result[
        "translations"
    ]["elastic"]:

        print(query)

    print("\n" + "-" * 60)
    print("SPLUNK SPL")
    print("-" * 60)

    for query in result[
        "translations"
    ]["splunk"]:

        print(query)

    print("\n" + "-" * 60)
    print("MICROSOFT SENTINEL KQL")
    print("-" * 60)

    for query in result[
        "translations"
    ]["sentinel_kql"]:

        print(query)

    output_file = save_report(
        result
    )

    print("\n" + "-" * 60)

    print(
        f"Translation report: "
        f"{output_file}"
    )

    print(
        "\nTranslation completed."
    )


if __name__ == "__main__":
    main()
