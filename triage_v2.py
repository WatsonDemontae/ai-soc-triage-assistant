"""Version 2: same findings, clearer instructions, fixed list of technique IDs."""
import json
from datetime import datetime

import triage

triage.SYSTEM_PROMPT = """You are a tier 1 SOC analyst. You will get one security finding.
Judge only the evidence in this finding.

Severity:
- informational: normal system activity
- low: slightly unusual, little risk
- medium: suspicious and needs checking, no proof an attacker succeeded
- high: evidence an attacker got in or gained more power
- critical: confirmed damage or data theft

Technique: pick the ID that describes the action, even if severity is low.
- T1110 Brute Force (password guessing, failed logins)
- T1136 Create Account
- T1531 Account Access Removal
- T1098 Account Manipulation
- T1548 Abuse Elevation Control Mechanism
- T1543 Create or Modify System Process
- T1046 Network Service Discovery
- T1489 Service Stop
- T1078 Valid Accounts
- T1021 Remote Services
- none: normal activity

Give exactly one next step and explain your reason in one sentence."""

triage.ANSWER_FORMAT["properties"]["technique"] = {
    "type": "string",
    "enum": ["T1110", "T1136", "T1531", "T1098", "T1548", "T1543",
             "T1046", "T1489", "T1078", "T1021", "none"],
}


def main():
    with open("findings.json", encoding="utf-8") as f:
        findings = json.load(f)

    results = []
    for number, finding in enumerate(findings, start=1):
        rule = finding.get("wazuh", {}).get("rule", {})
        answer = triage.ask_model(triage.evidence(finding))
        print(f"{number}/{len(findings)} done")
        results.append({
            "number": number,
            "title": rule.get("title"),
            "wazuh_level": rule.get("level"),
            "model_severity": answer["severity"],
            "model_technique": answer["technique"],
            "model_next_step": answer["next_step"],
            "model_reason": answer["reason"],
        })

    # Results only, so your existing labels file stays the newest one
    name = f"results_v2_{datetime.now():%Y%m%d_%H%M%S}.csv"
    triage.write_csv(name, results)
    print(f"\nDone. Wrote {name}")


if __name__ == "__main__":
    main()
