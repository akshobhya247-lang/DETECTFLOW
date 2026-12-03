
from pathlib import Path

from scripts.validate_rules import (
    RULES_DIR,
    validate_rule
)


def test_valid_sigma_rule():

    rule_path = RULES_DIR / "suspicious_powershell.yml"

    assert validate_rule(rule_path)


def test_invalid_sigma_rule(tmp_path):

    invalid_file = tmp_path / "invalid.yml"

    invalid_file.write_text(
        "this is not valid yaml: [",
        encoding="utf-8"
    )

    assert not validate_rule(invalid_file)
