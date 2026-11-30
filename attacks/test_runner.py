
import csv
import json
import sys
from pathlib import Path

import yaml

REPORTS_DIR = Path("reports")
TELEMETRY_FILE = Path("telemetry/parsed_events.csv")


def load_yaml(path):
    with open(path, "r", encoding="utf-8") as file:
        return yaml.safe_load(file)


def load_events():
    with open(
        TELEMETRY_FILE, "r", encoding="utf-8", newline=""
    ) as file:
        return list(csv.DictReader(file))


def matches_selection(event, selection):
    for expression, expected in selection.items():
        parts = expression.split("|", 1)
        field = parts[0].lower()
        operator = parts[1] if len(parts) == 2 else "equals"

        actual = str(event.get(field, ""))
        values = expected if isinstance(expected, list) else [expected]

        def matches_value(value):
            value = str(value)
            if operator == "endswith":
                return actual.lower().endswith(value.lower())
            if operator == "startswith":
                return actual.lower().startswith(value.lower())
            if operator == "contains":
                return value.lower() in actual.lower()
            if operator == "equals":
                return actual.lower() == value.lower()
            raise ValueError(f"Unsupported Sigma operator: {operator}")

        if not any(matches_value(value) for value in values):
            return False

    return True


def main():
    if len(sys.argv) != 2:
        print("Usage: python attacks/test_runner.py <test_case>")
        sys.exit(1)

    test_path = Path(sys.argv[1])
    if not test_path.exists():
        sys.exit(f"Test case not found: {test_path}")

    test_case = load_yaml(test_path)
    rule_path = Path(test_case["detection_rule"]["path"])
    if not rule_path.exists():
        sys.exit(f"Detection rule not found: {rule_path}")

    rule = load_yaml(rule_path)
    detection = rule.get("detection", {})
    condition = detection.get("condition", "").strip()
    selection = detection.get(condition)

    if not isinstance(selection, dict):
        sys.exit(f"Unsupported or missing detection selection: {condition}")

    expected = test_case["ground_truth"]["expected_detection"]
    behavior = test_case.get("expected_behavior", {})
    expected_image = behavior.get("image_endswith")

    fixture_path = test_case.get("test_fixture")

    if fixture_path:
    	fixture = json.loads(
        	Path(fixture_path).read_text(encoding="utf-8")
        )
    	events = [fixture]
    	telemetry_source = fixture.get("source", "test_fixture")
    else:
    	events = load_events()
    	telemetry_source = str(TELEMETRY_FILE)

    test_events = [
    	event for event in events
    	if str(event.get("event_id", "")) == str(
        	test_case.get("expected_telemetry", {}).get("event_id", "")
        )
    	and (
        	not expected_image
        	or str(event.get("image", "")).lower().endswith(
            		str(expected_image).lower()
                )
    	)
   ]
    # Do not silently pass a test when its required event is absent.
    if not test_events:
        print(f"Test ID: {test_case['test_id']}")
        print(f"Expected event: {expected_image}")
        print("RESULT: BLOCKED - no matching test event exists in parsed telemetry")
        print("Collect the event or supply a clearly labelled test fixture.")
        sys.exit(2)

    matches = [
        event for event in test_events
        if matches_selection(event, selection)
    ]

    actual = bool(matches)
    passed = expected == actual

    result = {
        "test_id": test_case["test_id"],
        "test_name": test_case["name"],
        "expected_detection": expected,
        "actual_detection": actual,
        "events_analyzed": len(test_events),
        "detection_matches": len(matches),
        "result": "PASS" if passed else "FAIL",
        "telemetry_source": telemetry_source,
        "event_filter": expected_image,
    }

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    output_path = REPORTS_DIR / f"{result['test_id']}_test_result.json"
    output_path.write_text(json.dumps(result, indent=4), encoding="utf-8")

    print("=" * 60)
    print("DetectionOps - Detection Test Runner")
    print("=" * 60)
    print(f"Test ID: {result['test_id']}")
    print(f"Test: {result['test_name']}")
    print(f"Events matching test filter: {len(test_events)}")
    print(f"Detection matches: {len(matches)}")
    print(f"Expected detection: {expected}")
    print(f"Actual detection: {actual}")
    print(f"RESULT: {result['result']}")
    print(f"Test report: {output_path}")

    if not passed:
        sys.exit(1)


if __name__ == "__main__":
    main()
