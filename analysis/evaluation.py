import json
from pathlib import Path


REPORTS_DIR = Path("reports")

DET001_TEST = REPORTS_DIR / "DET-001_test_result.json"
DET001_TIMING = REPORTS_DIR / "DET-001_timing_test_result.json"

DET002_NEGATIVE = REPORTS_DIR / "DET-002_negative_detection.json"

DET003_DETECTION = REPORTS_DIR / "DET-003_powershell_getdate_detection.json"

OUTPUT_FILE = REPORTS_DIR / "phase5_detection_evaluation.json"


def load_json(path):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def classify(expected_detection, actual_detection):
    if expected_detection is True and actual_detection is True:
        return "TP"

    if expected_detection is True and actual_detection is False:
        return "FN"

    if expected_detection is False and actual_detection is True:
        return "FP"

    if expected_detection is False and actual_detection is False:
        return "TN"

    return "UNCLASSIFIED"


def evaluate_det001():
    report = load_json(DET001_TEST)

    expected = report.get("expected_detection")
    actual = report.get("actual_detection")

    classification = classify(expected, actual)

    return {
        "test_id": "DET-001",
        "test_name": report.get(
            "test_name",
            "PowerShell Execution Detection Test"
        ),
        "expected_detection": expected,
        "actual_detection": actual,
        "detection_matches": report.get(
            "detection_matches",
            0
        ),
        "events_analyzed": report.get(
            "events_analyzed",
            0
        ),
        "classification": classification,
    }


def evaluate_det002():
    report = load_json(DET002_NEGATIVE)

    expected = False

    actual = (
        report.get("detection_matches", 0) > 0
    )

    classification = classify(expected, actual)

    return {
        "test_id": "DET-002",
        "test_name": "Negative Control Non-PowerShell Process",
        "expected_detection": expected,
        "actual_detection": actual,
        "detection_matches": report.get(
            "detection_matches",
            0
        ),
        "events_analyzed": report.get(
            "events_analyzed",
            0
        ),
        "classification": classification,
    }


def evaluate_det003():
    report = load_json(DET003_DETECTION)

    expected = True

    actual = (
        report.get("detection_matches", 0) > 0
    )

    classification = classify(expected, actual)

    return {
        "test_id": "DET-003",
        "test_name": "PowerShell Get-Date Detection Test",
        "expected_detection": expected,
        "actual_detection": actual,
        "detection_matches": report.get(
            "detection_matches",
            0
        ),
        "events_analyzed": report.get(
            "events_analyzed",
            0
        ),
        "classification": classification,
    }


def calculate_metrics(results):
    tp = sum(
        1 for result in results
        if result["classification"] == "TP"
    )

    fp = sum(
        1 for result in results
        if result["classification"] == "FP"
    )

    tn = sum(
        1 for result in results
        if result["classification"] == "TN"
    )

    fn = sum(
        1 for result in results
        if result["classification"] == "FN"
    )

    precision = (
        tp / (tp + fp)
        if (tp + fp) > 0
        else 0
    )

    recall = (
        tp / (tp + fn)
        if (tp + fn) > 0
        else 0
    )

    accuracy = (
        (tp + tn) / (tp + tn + fp + fn)
        if (tp + tn + fp + fn) > 0
        else 0
    )

    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "precision": precision,
        "recall": recall,
        "accuracy": accuracy,
    }


def load_timing_information():
    if not DET001_TIMING.exists():
        return {
            "available": False,
            "processing_time_ms": None,
        }

    report = load_json(DET001_TIMING)

    return {
        "available": True,
        "processing_time_ms": report.get(
            "processing_time_ms"
        ),
        "detection_start": report.get(
            "detection_start"
        ),
        "detection_end": report.get(
            "detection_end"
        ),
    }


def save_report(results, metrics, timing):
    REPORTS_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    report = {
        "project": "DetectionOps",

        "evaluation_stage": (
            "Detection Quality Evaluation"
        ),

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
    print("DetectionOps - Detection Quality Evaluation")
    print("=" * 60)

    results = []

    print("\nLoading DET-001...")

    if DET001_TEST.exists():
        results.append(
            evaluate_det001()
        )
    else:
        print("WARNING: DET-001 report not found.")

    print("Loading DET-002...")

    if DET002_NEGATIVE.exists():
        results.append(
            evaluate_det002()
        )
    else:
        print("WARNING: DET-002 report not found.")

    print("Loading DET-003...")

    if DET003_DETECTION.exists():
        results.append(
            evaluate_det003()
        )
    else:
        print("WARNING: DET-003 report not found.")

    if not results:
        print("\nNo evaluation reports found.")
        return

    metrics = calculate_metrics(results)

    timing = load_timing_information()

    print("\nEvaluation Results")
    print("-" * 60)

    for result in results:
        print(
            f"{result['test_id']}: "
            f"{result['classification']}"
        )

    print("\nConfusion Matrix")
    print("-" * 60)

    print(f"TP: {metrics['TP']}")
    print(f"FP: {metrics['FP']}")
    print(f"TN: {metrics['TN']}")
    print(f"FN: {metrics['FN']}")

    print("\nObserved Metrics")
    print("-" * 60)

    print(
        f"Precision: {metrics['precision']:.2f}"
    )

    print(
        f"Recall: {metrics['recall']:.2f}"
    )

    print(
        f"Accuracy: {metrics['accuracy']:.2f}"
    )

    if timing["available"]:
        print("\nDetection Timing")
        print("-" * 60)

        print(
            f"Processing time: "
            f"{timing['processing_time_ms']} ms"
        )

    save_report(
        results,
        metrics,
        timing
    )

    print(
        f"\nEvaluation report: {OUTPUT_FILE}"
    )

    print("\nEvaluation completed.")


if __name__ == "__main__":
    main()
