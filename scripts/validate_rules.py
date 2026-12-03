
from pathlib import Path

from sigma.rule import SigmaRule


# -----------------------------------------
# 1. PROJECT CONFIGURATION
# -----------------------------------------

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "rules"


# -----------------------------------------
# 2. VALIDATE ONE SIGMA RULE
# -----------------------------------------

def validate_rule(rule_path):

    print(f"\nChecking: {rule_path.name}")

    try:
        content = rule_path.read_text(encoding="utf-8")

        # Parse the YAML content as a Sigma rule.
        SigmaRule.from_yaml(content)

        print("STATUS: VALID")

        return True

    except Exception as error:

        print("STATUS: INVALID")
        print("ERROR:", error)

        return False


# -----------------------------------------
# 3. VALIDATE ALL RULES
# -----------------------------------------

def main():

    rule_files = sorted(
        list(RULES_DIR.glob("*.yml")) +
        list(RULES_DIR.glob("*.yaml"))
    )

    if not rule_files:

        print("No Sigma rules found.")

        return False

    results = []

    for rule_path in rule_files:

        result = validate_rule(rule_path)

        results.append(result)

    # Calculate summary.
    total = len(results)

    passed = sum(results)

    failed = total - passed

    print("\n========== VALIDATION SUMMARY ==========")

    print("Total rules:", total)
    print("Valid rules:", passed)
    print("Invalid rules:", failed)

    return failed == 0


# -----------------------------------------
# 4. PROGRAM ENTRY POINT
# -----------------------------------------

if __name__ == "__main__":

    success = main()

    raise SystemExit(0 if success else 1)
