
import json
from pathlib import Path

REPORTS_DIR = Path("reports")
OUTPUT_FILE = REPORTS_DIR / "phase5_detection_evaluation.json"
TIMING_FILE = REPORTS_DIR / "DET-001_timing_test_result.json"

TEST_FILES = [
    ("DET-001", REPORTS_DIR / "DET-001_test_result.json"),
    ("DET-002", REPORTS_DIR / "DET-002_test_result.json"),
    ("DET-003", REPORTS_DIR / "DET-003_test_result.json"),
    ("DET-004", REPORTS_DIR / "DET-004_test_result.json"),
]


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def classify(expected, actual):
    if expected is True and actual is True:
        return "TP"
    if expected is True and actual is False:
        return "FN"
    if expected is False and actual is True:
        return "FP"
    if expected is False and actual is False:
        return "TN"
    return "UNCLASSIFIED"


def calculate_metrics(results):
    tp = sum(r["classification"] == "TP" for r in results)
    fp = sum(r["classification"] == "FP" for r in results)
    tn = sum(r["classification"] == "TN" for r in results)
    fn = sum(r["classification"] == "FN" for r in results)

    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if tp + fp else 0
    recall = tp / (tp + fn) if tp + fn else 0
    accuracy = (tp + tn) / total if total else 0

    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "precision": precision,
        "recall": recall,
        "accuracy": accuracy,
    }


def main():
    results = []

    for test_id, path in TEST_FILES:
        if not path.exists():
            print(f"WARNING: Missing report for {test_id}: {path}")
            continue

        report = load_json(path)

        # A blocked or failed test must not be counted as a successful
        # negative result simply because its match count is zero.
        status = report.get("result", "UNKNOWN")
        expected = report.get("expected_detection")
        actual = report.get("actual_detection")

        if status != "PASS" or not isinstance(expected, bool) or not isinstance(actual, bool):
            classification = "UNCLASSIFIED"
        else:
            classification = classify(expected, actual)

        results.append({
            "test_id": test_id,
            "test_name": report.get("test_name", test_id),
            "expected_detection": expected,
            "actual_detection": actual,
            "events_analyzed": report.get("events_analyzed", 0),
            "detection_matches": report.get("detection_matches", 0),
            "classification": classification,
            "result": status,
            "telemetry_source": report.get("telemetry_source", "not recorded"),
        })

    classified_results = [
        r for r in results
        if r["classification"] in {"TP", "FP", "TN", "FN"}
    ]
    metrics = calculate_metrics(classified_results)

    timing = {
        "available": False,
        "processing_time_ms": None,
        "measurement_note": "No timing report available.",
    }
    if TIMING_FILE.exists():
        timing_report = load_json(TIMING_FILE)
        timing = {
            "available": True,
            "processing_time_ms": timing_report.get("processing_time_ms"),
            "detection_start": timing_report.get("detection_start"),
            "detection_end": timing_report.get("detection_end"),
            "measurement_note": (
                "Previously recorded timing measurement; "
                "not re-measured during this evaluation run."
            ),
        }

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    output = {
        "project": "DetectionOps",
        "evaluation_stage": "Detection Quality Evaluation",
        "tests_evaluated": len(results),
        "test_results": results,
        "confusion_matrix": {
            "TP": metrics["TP"],
            "FP": metrics["FP"],
            "TN": metrics["TN"],
            "FN": metrics["FN"],
        },
        "metrics": {
            "precision": metrics["precision"],
            "recall": metrics["recall"],
            "accuracy": metrics["accuracy"],
        },
        "timing": timing,
    }

    with open(OUTPUT_FILE, "w", encoding="utf-8") as file:
        json.dump(output, file, indent=4)

    print("=" * 60)
    print("DetectionOps - Detection Quality Evaluation")
    print("=" * 60)
    for result in results:
        print(
            f"{result['test_id']}: {result['classification']} "
            f"({result['result']})"
        )

    print("\nConfusion Matrix")
    for key in ("TP", "FP", "TN", "FN"):
        print(f"{key}: {metrics[key]}")

    print("\nObserved Metrics")
    print(f"Precision: {metrics['precision']:.2f}")
    print(f"Recall: {metrics['recall']:.2f}")
    print(f"Accuracy: {metrics['accuracy']:.2f}")

    if timing["available"]:
        print(f"Previously recorded processing time: {timing['processing_time_ms']} ms")

    print(f"\nEvaluation report: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
