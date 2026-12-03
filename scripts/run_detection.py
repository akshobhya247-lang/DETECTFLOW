
import json
import sys
from pathlib import Path

import yaml


# --------------------------------------------------
# 1. PROJECT PATHS
# --------------------------------------------------

ROOT = Path(__file__).resolve().parents[1]

RULE_FILE = ROOT / "rules" / "suspicious_powershell.yml"
EVENT_FILE = ROOT / "test-data" / "events.jsonl"
REPORT_FILE = ROOT / "reports" / "detection_report.json"


# --------------------------------------------------
# 2. LOAD SIGMA RULE
# --------------------------------------------------

def load_rule(path):
    """Load a Sigma YAML rule."""

    with open(path, "r", encoding="utf-8") as file:
        return yaml.safe_load(file)


# --------------------------------------------------
# 3. LOAD SECURITY EVENTS
# --------------------------------------------------

def load_events(path):
    """Load events from a JSON Lines file."""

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


# --------------------------------------------------
# 4. MATCH FIELD VALUES
# --------------------------------------------------

def match_value(actual, expected, modifier):
    """Compare an event value with a rule value."""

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


# --------------------------------------------------
# 5. EVALUATE THE DETECTION RULE
# --------------------------------------------------

def matches_rule(rule, event):
    """Check whether an event matches our supported rule."""

    detection = rule.get("detection", {})

    selection = detection.get("selection")

    if not isinstance(selection, dict):
        raise ValueError(
            "This starter engine requires a selection mapping."
        )

    condition = detection.get("condition", "selection")

    if condition.strip().lower() != "selection":
        raise ValueError(
            "Starter engine supports only: condition: selection"
        )

    # Every field in the selection must match.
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


# --------------------------------------------------
# 6. RUN DETECTION
# --------------------------------------------------

def run_detection():

    print("\n========== DETECTFLOW ==========")
    print("Starting detection engine...\n")

    # Load rule and events
    rule = load_rule(RULE_FILE)
    events = load_events(EVENT_FILE)

    if not events:
        raise ValueError("No security events found.")

    results = []

    # Analyse every event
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

    # Calculate statistics
    correct = sum(
        result["correct"] for result in results
    )

    matched_count = sum(
        result["matched"] for result in results
    )

    accuracy = (
        round(correct / len(results) * 100, 2)
        if results else 0
    )

    # Prepare report
    report = {
        "rule": rule.get("title"),
        "total_events": len(results),
        "matched_events": matched_count,
        "correct_results": correct,
        "accuracy": accuracy,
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

    # Display results
    print("Detection:", report["rule"])
    print("Total events:", report["total_events"])
    print("Matched events:", matched_count)
    print("Correct results:", correct)
    print("Accuracy:", str(accuracy) + "%")

    print("\n---------- EVENT RESULTS ----------")

    for result in results:

        status = (
            "MATCH" if result["matched"]
            else "NO MATCH"
        )

        test_status = (
            "PASS" if result["correct"]
            else "FAIL"
        )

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


# --------------------------------------------------
# 7. PROGRAM ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":

    try:
        run_detection()

    except Exception as error:

        print("\nDETECTION ENGINE ERROR:")
        print(error)

        sys.exit(1)
