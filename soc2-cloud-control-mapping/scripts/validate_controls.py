
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INPUT_FILE = ROOT / "artifacts" / "configuration-evidence" / "control-input.json"
OUTPUT_FILE = ROOT / "artifacts" / "test-results" / "control-validation.json"
POLICY_FILE = ROOT / "policies" / "soc2.rego"


def main():
    if not INPUT_FILE.exists():
        print(f"ERROR: Input file not found: {INPUT_FILE}")
        return 2

    try:
        with INPUT_FILE.open("r", encoding="utf-8") as file:
            json.load(file)

        command = [
            "opa", "eval",
            "--format=json",
            "--input", str(INPUT_FILE),
            "--data", str(POLICY_FILE),
            "data.soc2.deny"
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=True
        )

        opa_output = json.loads(result.stdout)
        violations = []

        if opa_output.get("result"):
            violations = opa_output["result"][0]["expressions"][0]["value"]

        report = {
            "project": "SOC 2 Cloud Security Control Mapping",
            "assessment_time_utc": datetime.now(timezone.utc).isoformat(),
            "assessment_type": "Local policy evaluation",
            "policy_file": "policies/soc2.rego",
            "input_file": "artifacts/configuration-evidence/control-input.json",
            "status": "PASS" if not violations else "FAIL",
            "violation_count": len(violations),
            "violations": violations,
            "aws_deployment_verified": False
        }

        OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

        with OUTPUT_FILE.open("w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)

        print(json.dumps(report, indent=4))
        print(f"\nEvidence report saved to: {OUTPUT_FILE}")

        return 0 if not violations else 1

    except (OSError, json.JSONDecodeError, subprocess.CalledProcessError) as error:
        print(f"ERROR: {error}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
