import getpass
import json
import sys

import requests
import urllib3

# The lab uses a self-signed certificate and we connect through an SSH tunnel,
# so certificate checking is turned off. Do not do this on a real network.
urllib3.disable_warnings()

URL = "https://127.0.0.1:9200/wazuh-findings-v5-*/_search"

# Optional: "python get_findings.py 30" pulls only the last 30 minutes
since = f"now-{int(sys.argv[1])}m" if len(sys.argv) > 1 else "now-7d"

password = getpass.getpass("Wazuh admin password: ")

# Up to 200 findings, newest first
query = {
    "size": 200,
    "sort": [{"@timestamp": "desc"}],
    "query": {"range": {"@timestamp": {"gte": since}}},
}

response = requests.post(
    URL, json=query, auth=("admin", password), verify=False, timeout=30
)
response.raise_for_status()

findings = [hit["_source"] for hit in response.json()["hits"]["hits"]]

with open("findings.json", "w", encoding="utf-8") as f:
    json.dump(findings, f, indent=2)

print(f"Saved {len(findings)} findings to findings.json")

if findings:
    print("\nNewest finding:\n")
    print(json.dumps(findings[0], indent=2))
