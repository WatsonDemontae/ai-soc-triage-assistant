import csv
import json
from datetime import datetime

import requests

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "qwen3:8b"
LEVELS = ["informational", "low", "medium", "high", "critical"]

SYSTEM_PROMPT = """You are a tier 1 SOC analyst. You will get one security finding.
Rate its severity, name the MITRE ATT&CK technique ID (or "none" if the activity
looks normal), give exactly one next step, and explain your reason in one sentence."""

# Forces the model to answer in this exact shape
ANSWER_FORMAT = {
    "type": "object",
    "properties": {
        "severity": {"type": "string", "enum": LEVELS},
        "technique": {"type": "string"},
        "next_step": {"type": "string"},
        "reason": {"type": "string"},
    },
    "required": ["severity", "technique", "next_step", "reason"],
}


def evidence(finding):
    """What the model is allowed to see. Wazuh's own rating is left out."""
    event = finding.get("event", {})
    return {
        "time": finding.get("@timestamp"),
        "host": finding.get("host", {}).get("hostname"),
        "action": event.get("action"),
        "outcome": event.get("outcome"),
        "user": finding.get("user", {}).get("name"),
        "source_ip": finding.get("source", {}).get("ip"),
        "log_line": event.get("original") or finding.get("message"),
    }


def ask_model(item):
    response = requests.post(
        OLLAMA_URL,
        json={
            "model": MODEL,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(item)},
            ],
            "format": ANSWER_FORMAT,
            "think": False,
            "stream": False,
            "options": {"temperature": 0, "seed": 42},
        },
        timeout=300,
    )
    response.raise_for_status()
    return json.loads(response.json()["message"]["content"])


def safe(value):
    """Stops log text from running as a formula when the CSV opens in Excel."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@")) else text


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows([{k: safe(v) for k, v in row.items()} for row in rows])


def main():
    with open("findings.json", encoding="utf-8") as f:
        findings = json.load(f)

    if not findings:
        print("findings.json is empty. Run get_findings.py first.")
        return

    results, labels = [], []
    for number, finding in enumerate(findings, start=1):
        item = evidence(finding)
        rule = finding.get("wazuh", {}).get("rule", {})
        answer = ask_model(item)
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
        labels.append({"number": number, **item, "my_severity": "", "my_technique": ""})

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    write_csv(f"results_{stamp}.csv", results)
    write_csv(f"labels_{stamp}.csv", labels)
    print(f"\nDone. Wrote results_{stamp}.csv and labels_{stamp}.csv")


if __name__ == "__main__":
    main()
