
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml


# ==================================================
# 1. PROJECT CONFIGURATION
# ==================================================

ROOT = Path(__file__).resolve().parents[1]

RULE_FILE = ROOT / "rules" / "suspicious_powershell.yml"
EVENT_FILE = ROOT / "test-data" / "events.jsonl"
REPORT_FILE = ROOT / "reports" / "detection_report.json"


# ==================================================
# 2. LOAD SIGMA RULE
# ==================================================

def load_rule(path):
    """Load a Sigma YAML rule."""

    with open(path, "r", encoding="utf-8") as file:
        return yaml.safe_load(file)


# ==================================================
# 3. LOAD SECURITY EVENTS
# ==================================================

def load_events(path):
    """Load security events from JSONL."""

    events = []

    with open(path, "r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                events.append(json.loads(line))

            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON on line {line_number}: {error}"
                ) from error

    return events


# ==================================================
# 4. MATCH FIELD VALUES
# ==================================================

def match_value(actual, expected, modifier):
    """Compare event values with Sigma rule values."""

    if isinstance(expected, list):
        return any(
            match_value(actual, value, modifier)
            for value in expected
        )

    actual = str(actual).lower()
    expected = str(expected).lower()

    if modifier == "contains":
        return expected in actual

    elif modifier == "endswith":
        return actual.endswith(expected)

    elif modifier == "startswith":
        return actual.startswith(expected)

    elif modifier == "exact":
        return actual == expected

    else:
        raise ValueError(
            f"Unsupported Sigma modifier: {modifier}"
        )


# ==================================================
# 5. EVALUATE DETECTION RULE
# ==================================================

def matches_rule(rule, event):
    """Evaluate the supported Sigma selection."""

    detection = rule.get("detection", {})

    selection = detection.get("selection")

    if not isinstance(selection, dict):
        raise ValueError(
            "This starter engine requires a selection mapping."
        )

    condition = detection.get("condition", "selection")

    if not isinstance(condition, str) or condition.strip().lower() != "selection":
        raise ValueError(
            "Starter engine supports only: condition: selection"
        )

    for field, expected in selection.items():

        parts = field.split("|")

        field_name = parts[0]
        modifier = parts[1] if len(parts) > 1 else "exact"

        if field_name not in event:
            return False

        if not match_value(
            event[field_name],
            expected,
            modifier
        ):
            return False

    return True


# ==================================================
# 6. RUN DETECTION ENGINE
# ==================================================

def run_detection():

    print("\n========== DETECTFLOW ==========")
    print("Starting detection engine...\n")

    # Load rule and events
    rule = load_rule(RULE_FILE)
    events = load_events(EVENT_FILE)

    if not events:
        raise ValueError("No security events found.")

    results = []

    # Analyse events
    for event in events:

        matched = matches_rule(rule, event)
        expected = event.get("expected")

        if not isinstance(expected, bool):
            raise ValueError(
                f"Event {event.get('event_id')} "
                "must have a boolean expected value."
            )

        results.append({
            "event_id": event.get("event_id"),
            "matched": matched,
            "expected": expected,
            "correct": matched == expected
        })

    # --------------------------------------------------
    # 7. CALCULATE DETECTION METRICS
    # --------------------------------------------------

    correct = sum(r["correct"] for r in results)

    matched_count = sum(r["matched"] for r in results)

    true_positives = sum(
        r["matched"] and r["expected"]
        for r in results
    )

    false_positives = sum(
        r["matched"] and not r["expected"]
        for r in results
    )

    true_negatives = sum(
        not r["matched"] and not r["expected"]
        for r in results
    )

    false_negatives = sum(
        not r["matched"] and r["expected"]
        for r in results
    )

    total = len(results)

    accuracy = round(correct / total * 100, 2)

    precision = round(
        true_positives /
        (true_positives + false_positives) * 100,
        2
    ) if true_positives + false_positives else 0

    recall = round(
        true_positives /
        (true_positives + false_negatives) * 100,
        2
    ) if true_positives + false_negatives else 0

    # --------------------------------------------------
    # 8. GENERATE DETECTION REPORT
    # --------------------------------------------------

    report = {

        "project": "DETECTFLOW",

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "rule": rule.get("title"),
        "rule_id": rule.get("id"),
        "severity": rule.get("level"),

        "total_events": total,
        "matched_events": matched_count,
        "correct_results": correct,

        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,

        "true_positives": true_positives,
        "false_positives": false_positives,
        "true_negatives": true_negatives,
        "false_negatives": false_negatives,

        "results": results
    }

    # Save report
    REPORT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        REPORT_FILE,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(report, file, indent=4)

    # --------------------------------------------------
    # 9. DISPLAY RESULTS
    # --------------------------------------------------

    print("Detection:", report["rule"])
    print("Total events:", total)
    print("Matched events:", matched_count)
    print("Correct results:", correct)

    print("\n---------- DETECTION METRICS ----------")

    print("Accuracy:", str(accuracy) + "%")
    print("Precision:", str(precision) + "%")
    print("Recall:", str(recall) + "%")

    print("True Positives:", true_positives)
    print("False Positives:", false_positives)
    print("True Negatives:", true_negatives)
    print("False Negatives:", false_negatives)

    print("\n---------- EVENT RESULTS ----------")

    for result in results:

        status = "MATCH" if result["matched"] else "NO MATCH"

        test_status = "PASS" if result["correct"] else "FAIL"

        print(
            result["event_id"],
            "|",
            status,
            "|",
            test_status
        )

    print("\nReport saved to:")
    print(REPORT_FILE)

    print("\nDETECTFLOW execution completed.")


# ==================================================
# 10. PROGRAM ENTRY POINT
# ==================================================

if __name__ == "__main__":

    try:
        run_detection()

    except Exception as error:

        print("\nDETECTION ENGINE ERROR:")
        print(error)

        sys.exit(1)
