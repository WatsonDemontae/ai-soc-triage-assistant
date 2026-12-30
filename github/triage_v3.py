"""Version 3: the model also sees what happened on that host in the last 10 minutes."""
import json
import re
from datetime import datetime, timedelta

import triage

MINUTES_BACK = 10
MAX_LINES = 20

triage.SYSTEM_PROMPT = """You are a tier 1 SOC analyst. You will get one security finding
and a summary of earlier activity on the same host, oldest first.
Rate only the finding. Use the earlier activity as context.

Severity:
- informational: normal system activity
- low: slightly unusual, little risk
- medium: suspicious and needs checking, no proof an attacker succeeded
- high: evidence an attacker got in or gained more power, including an account
  being given admin rights
- critical: confirmed damage or data theft

Technique: pick the ID that describes the action in the finding, even if severity is low.
- T1110 Brute Force (password guessing, failed logins)
- T1136 Create Account
- T1531 Account Access Removal
- T1098 Account Manipulation
- T1003 OS Credential Dumping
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
    "enum": ["T1110", "T1136", "T1531", "T1098", "T1003", "T1548", "T1543",
             "T1046", "T1489", "T1078", "T1021", "none"],
}


def when(finding):
    # Seconds are enough here; the full text is used for exact ordering
    return datetime.strptime(finding["@timestamp"][:19], "%Y-%m-%dT%H:%M:%S")


def host(finding):
    return finding.get("host", {}).get("hostname")


def short_line(finding):
    """Drops the date, process number and port so repeated events look the same."""
    line = triage.evidence(finding)["log_line"] or ""
    line = re.sub(r"^\w{3}\s+\d+ [\d:]+ \S+ ", "", line)
    line = re.sub(r"\[\d+\]", "", line, count=1)
    return re.sub(r"port \d+", "port N", line)


def earlier_activity(finding, findings):
    start = when(finding) - timedelta(minutes=MINUTES_BACK)
    earlier = [f for f in findings
               if host(f) == host(finding)
               and f["@timestamp"] < finding["@timestamp"]
               and when(f) >= start]
    earlier.sort(key=lambda f: f["@timestamp"])

    counts = {}
    for item in earlier:
        line = short_line(item)
        counts[line] = counts.pop(line, 0) + 1   # keeps the latest position
    return [f"{count}x {line}" for line, count in counts.items()][-MAX_LINES:]


def main():
    with open("findings.json", encoding="utf-8") as f:
        findings = json.load(f)

    results = []
    for number, finding in enumerate(findings, start=1):
        rule = finding.get("wazuh", {}).get("rule", {})
        context = earlier_activity(finding, findings)
        answer = triage.ask_model({
            "finding": triage.evidence(finding),
            "earlier_activity": context,
        })
        print(f"{number}/{len(findings)} done")
        results.append({
            "number": number,
            "title": rule.get("title"),
            "wazuh_level": rule.get("level"),
            "model_severity": answer["severity"],
            "model_technique": answer["technique"],
            "model_next_step": answer["next_step"],
            "model_reason": answer["reason"],
            "context_shown": " | ".join(context),
        })

    # Results only, so your existing labels file stays the newest one
    name = f"results_v3_{datetime.now():%Y%m%d_%H%M%S}.csv"
    triage.write_csv(name, results)
    print(f"\nDone. Wrote {name}")


if __name__ == "__main__":
    main()
