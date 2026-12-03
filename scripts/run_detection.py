
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml


# ==================================================
# 1. PROJECT CONFIGURATION
# ==================================================

ROOT = Path(__file__).resolve().parents[1]

RULES_DIR = ROOT / "rules"
RULE_FILE = RULES_DIR / "suspicious_powershell.yml"

EVENT_FILE = ROOT / "test-data" / "events.jsonl"
REPORT_FILE = ROOT / "reports" / "detection_report.json"


# ==================================================
# 2. LOAD SIGMA RULES
# ==================================================

def load_rule(path):
    """Load one Sigma YAML rule."""

    with open(path, "r", encoding="utf-8") as file:
        return yaml.safe_load(file)


def load_rules():
    """Automatically discover and load all Sigma rules."""

    rule_files = sorted(
        list(RULES_DIR.glob("*.yml")) +
        list(RULES_DIR.glob("*.yaml"))
    )

    if not rule_files:
        raise ValueError("No Sigma rules found.")

    rules = []

    for rule_path in rule_files:

        rule = load_rule(rule_path)

        if not isinstance(rule, dict):
            raise ValueError(f"Invalid rule: {rule_path.name}")

        rules.append({
            "filename": rule_path.name,
            "rule": rule
        })

    return rules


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
# 5. EVALUATE A DETECTION RULE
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

    if (
        not isinstance(condition, str)
        or condition.strip().lower() != "selection"
    ):
        raise ValueError(
            "Starter engine supports only: condition: selection"
        )

    for field, expected in selection.items():

        parts = field.split("|")

        field_name = parts[0]
        modifier = parts[1] if len(parts) > 1 else "exact"

        if len(parts) > 2:
            raise ValueError("Multiple modifiers are not supported.")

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
# 6. CALCULATE METRICS
# ==================================================

def calculate_metrics(results):
    """Calculate detection metrics for one rule."""

    total = len(results)

    tp = sum(
        result["matched"] and result["expected"]
        for result in results
    )

    fp = sum(
        result["matched"] and not result["expected"]
        for result in results
    )

    tn = sum(
        not result["matched"] and not result["expected"]
        for result in results
    )

    fn = sum(
        not result["matched"] and result["expected"]
        for result in results
    )

    correct = tp + tn

    accuracy = round(correct / total * 100, 2) if total else 0

    precision = round(
        tp / (tp + fp) * 100,
        2
    ) if tp + fp else 0

    recall = round(
        tp / (tp + fn) * 100,
        2
    ) if tp + fn else 0

    return {
        "total_events": total,
        "matched_events": tp + fp,
        "correct_results": correct,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn
    }


# ==================================================
# 7. RUN MULTI-RULE DETECTION
# ==================================================

def run_detection():

    print("\n========== DETECTFLOW ==========")
    print("Starting multi-rule detection engine...\n")

    rules = load_rules()
    events = load_events(EVENT_FILE)

    if not events:
        raise ValueError("No security events found.")

    print("Rules discovered:", len(rules))
    print("Events loaded:", len(events))

    per_rule_reports = []

    # Execute every rule against every event.
    for rule_item in rules:

        filename = rule_item["filename"]
        rule = rule_item["rule"]

        print("\n----------------------------------")
        print("Executing:", filename)
        print("Rule:", rule.get("title"))

        rule_results = []

        for event in events:

            expected_rules = event.get("expected_rules")

            if not isinstance(expected_rules, list):
                raise ValueError(
                    f"Event {event.get('event_id')} "
                    "must contain an expected_rules list."
                )

            if not all(isinstance(name, str) for name in expected_rules):
                raise ValueError(
                    f"Invalid expected_rules in event "
                    f"{event.get('event_id')}."
                )

            matched = matches_rule(rule, event)
            expected = filename in expected_rules

            rule_results.append({
                "event_id": event.get("event_id"),
                "matched": matched,
                "expected": expected,
                "correct": matched == expected
            })

        metrics = calculate_metrics(rule_results)

        per_rule_reports.append({
            "filename": filename,
            "title": rule.get("title"),
            "rule_id": rule.get("id"),
            "severity": rule.get("level"),
            **metrics,
            "results": rule_results
        })

        print("Matched events:", metrics["matched_events"])
        print("Accuracy:", str(metrics["accuracy"]) + "%")
        print("Precision:", str(metrics["precision"]) + "%")
        print("Recall:", str(metrics["recall"]) + "%")

    # --------------------------------------------------
    # 8. GENERATE COMBINED REPORT
    # --------------------------------------------------

    report = {
        "project": "DETECTFLOW",

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "total_rules": len(rules),
        "total_events": len(events),

        "rules": per_rule_reports
    }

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
    # 9. DISPLAY FINAL RESULTS
    # --------------------------------------------------

    print("\n========== FINAL SUMMARY ==========")

    print("Total rules executed:", len(rules))
    print("Total events analysed:", len(events))

    for item in per_rule_reports:

        print("\nRule:", item["filename"])
        print("Accuracy:", str(item["accuracy"]) + "%")
        print("Precision:", str(item["precision"]) + "%")
        print("Recall:", str(item["recall"]) + "%")

        print(
            "TP:", item["true_positives"],
            "| FP:", item["false_positives"],
            "| TN:", item["true_negatives"],
            "| FN:", item["false_negatives"]
        )

    print("\nReport saved to:")
    print(REPORT_FILE)

    print("\nDETECTFLOW execution completed successfully.")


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
