import json
import pytest

from scripts.run_detection import (
    RULE_FILE,
    load_rule,
    load_events,
    match_value,
    matches_rule
)


# -----------------------------------------
# 1. LOAD THE SIGMA RULE
# -----------------------------------------

@pytest.fixture
def detection_rule():
    return load_rule(RULE_FILE)


# -----------------------------------------
# 2. TEST VALUE MATCHING
# -----------------------------------------

def test_contains_modifier():

    assert match_value(
        "powershell.exe -EncodedCommand TEST",
        "-EncodedCommand",
        "contains"
    )


def test_endswith_modifier():

    assert match_value(
        "C:\\Windows\\powershell.exe",
        "\\powershell.exe",
        "endswith"
    )


def test_startswith_modifier():

    assert match_value(
        "powershell.exe -Command test",
        "powershell.exe",
        "startswith"
    )


def test_matching_is_case_insensitive():

    assert match_value(
        "POWERSHELL.EXE",
        "powershell.exe",
        "exact"
    )


# -----------------------------------------
# 3. TEST DETECTION ENGINE
# -----------------------------------------

def test_encoded_powershell_matches(detection_rule):

    event = {
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "CommandLine": "powershell.exe -EncodedCommand TEST"
    }

    assert matches_rule(detection_rule, event)


def test_notepad_does_not_match(detection_rule):

    event = {
        "Image": "C:\\Windows\\System32\\notepad.exe",
        "CommandLine": "notepad.exe"
    }

    assert not matches_rule(detection_rule, event)


def test_normal_powershell_does_not_match(detection_rule):

    event = {
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "CommandLine": "powershell.exe -NoProfile -File maintenance.ps1"
    }

    assert not matches_rule(detection_rule, event)


def test_missing_event_field_does_not_match(detection_rule):

    event = {
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    }

    assert not matches_rule(detection_rule, event)


# -----------------------------------------
# 4. TEST EVENT FILE LOADING
# -----------------------------------------

def test_load_events(tmp_path):

    event_file = tmp_path / "events.jsonl"

    event_file.write_text(
        json.dumps({
            "event_id": "TEST-001",
            "Image": "notepad.exe"
        }) + "\n",
        encoding="utf-8"
    )

    events = load_events(event_file)

    assert len(events) == 1
    assert events[0]["event_id"] == "TEST-001"


def test_invalid_json_is_rejected(tmp_path):

    event_file = tmp_path / "invalid.jsonl"

    event_file.write_text(
        "{invalid json}\n",
        encoding="utf-8"
    )

    with pytest.raises(ValueError):
        load_events(event_file)


# -----------------------------------------
# 5. TEST UNSUPPORTED CONDITIONS
# -----------------------------------------

def test_unsupported_condition_is_rejected(detection_rule):

    invalid_rule = detection_rule.copy()

    invalid_rule["detection"] = {
        "selection": {
            "Image": "powershell.exe"
        },
        "condition": "selection or filter"
    }

    event = {
        "Image": "powershell.exe"
    }

    with pytest.raises(ValueError):
        matches_rule(invalid_rule, event)