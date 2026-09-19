import csv
import sys
from pathlib import Path

import yaml


TELEMETRY_FILE = Path("telemetry/parsed_events.csv")


def load_rule(rule_path):
    with open(rule_path, "r", encoding="utf-8") as file:
        return yaml.safe_load(file)


def load_telemetry():
    with open(
        TELEMETRY_FILE,
        "r",
        encoding="utf-8",
        newline=""
    ) as file:
        return list(csv.DictReader(file))


def matches_selection(event, selection):
    """
    Evaluate Sigma selection fields against one telemetry event.
    Currently supports:
        field
        field|endswith
        field|startswith
        field|contains
    """

    for expression, expected_value in selection.items():

        if "|" in expression:
            field, operator = expression.split("|", 1)
        else:
            field = expression
            operator = "equals"

        actual_value = event.get(field.lower(), "")

        if isinstance(expected_value, list):
            values = expected_value
        else:
            values = [expected_value]

        matched = False

        for value in values:
            value = str(value)
            actual = str(actual_value)

            if operator == "endswith":
                if actual.lower().endswith(value.lower()):
                    matched = True

            elif operator == "startswith":
                if actual.lower().startswith(value.lower()):
                    matched = True

            elif operator == "contains":
                if value.lower() in actual.lower():
                    matched = True

            elif operator == "equals":
                if actual.lower() == value.lower():
                    matched = True

        if not matched:
            return False

    return True


def evaluate_rule(rule, events):
    detection = rule.get("detection", {})
    condition = detection.get("condition", "")

    if not condition:
        raise ValueError("Sigma rule is missing a detection condition.")

    selection_name = condition.strip()

    selection = detection.get(selection_name)

    if not isinstance(selection, dict):
        raise ValueError(
            f"Detection selection '{selection_name}' was not found."
        )

    matches = []

    for event in events:

        if matches_selection(event, selection):
            matches.append(event)

    return matches


def main():

    if len(sys.argv) != 2:
        print(
            "Usage: python testing/detection_engine.py "
            "<sigma_rule>"
        )
        sys.exit(1)

    rule_path = Path(sys.argv[1])

    if not rule_path.exists():
        print(f"Rule not found: {rule_path}")
        sys.exit(1)

    print("=" * 60)
    print("DetectionOps - Sigma Detection Engine")
    print("=" * 60)

    print(f"\nRule: {rule_path}")
    print(f"Telemetry: {TELEMETRY_FILE}")

    rule = load_rule(rule_path)
    events = load_telemetry()

    print(f"Telemetry events loaded: {len(events)}")

    matches = evaluate_rule(rule, events)

    print(f"\nDetection matches: {len(matches)}")

    if matches:
        print("\nMATCHED EVENTS")
        print("-" * 60)

        for event in matches:
            print(f"Timestamp: {event['timestamp']}")
            print(f"Image: {event['image']}")
            print(f"CommandLine: {event['command_line']}")
            print(f"ParentImage: {event['parent_image']}")
            print("-" * 60)

    else:
        print("\nNo matching events found.")

    print("\nDetection completed.")


if __name__ == "__main__":
    main()
