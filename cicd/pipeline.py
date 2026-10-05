import subprocess
import sys
from pathlib import Path


PROJECT_ROOT = Path(".")
PRODUCTION_RULE = Path(
    "rules/windows/suspicious_powershell.yml"
)


def run_step(name, command):
    print("\n" + "=" * 70)
    print(f"CI/CD STEP: {name}")
    print("=" * 70)

    print("Command:")
    print(" ".join(command))

    result = subprocess.run(command)

    if result.returncode != 0:
        print(f"\n❌ {name} FAILED")
        return False

    print(f"\n✅ {name} PASSED")
    return True


def main():

    print("=" * 70)
    print("DetectionOps - CI/CD Detection Pipeline")
    print("=" * 70)

    print(f"\nProduction rule:")
    print(PRODUCTION_RULE)

    if not PRODUCTION_RULE.exists():
        print("\n❌ Production rule not found.")
        sys.exit(1)

    python = sys.executable

    steps = [

        (
            "Sigma Rule Validation",
            [
                python,
                "validator/validator.py",
                str(PRODUCTION_RULE),
            ],
        ),

        (
            "Detection Evaluation",
            [
                python,
                "analysis/evaluation.py",
            ],
        ),

        (
            "MITRE ATT&CK Coverage",
            [
                python,
                "analysis/attack_coverage.py",
            ],
        ),

        (
            "Rule Quality Analysis",
            [
                python,
                "analysis/rule_quality.py",
            ],
        ),

        (
            "Sigma Translation",
            [
                python,
                "translation/translator.py",
                str(PRODUCTION_RULE),
            ],
        ),
    ]

    passed = 0
    failed = 0

    for name, command in steps:

        success = run_step(
            name,
            command
        )

        if success:
            passed += 1
        else:
            failed += 1
            break

    print("\n" + "=" * 70)
    print("CI/CD PIPELINE SUMMARY")
    print("=" * 70)

    print(f"Steps passed: {passed}")
    print(f"Steps failed: {failed}")

    if failed == 0:
        print("\nPIPELINE RESULT: PASS")
        sys.exit(0)

    print("\nPIPELINE RESULT: FAIL")
    sys.exit(1)


if __name__ == "__main__":
    main()
