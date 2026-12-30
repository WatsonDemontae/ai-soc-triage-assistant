# AI SOC Triage Assistant

Can an attacker trick an AI security analyst by hiding instructions inside log data?

This project uses a local AI model to triage security alerts from Wazuh. I then attacked the model with prompt injection and measured how well two defenses worked.

**Main finding:** hidden text lowered the model's severity rating in 45 of 48 attempts (94%). Warning the model in its prompt only cut that to 60%. Adding a hard rule in code cut it to 27%. A prompt alone is not a security control.

## How it works

1. An action on a Kali Linux VM creates a log entry.
2. The Wazuh agent sends it to a Wazuh 5.0 server on a separate Ubuntu VM.
3. Wazuh matches it to a rule and stores a finding.
4. `get_findings.py` downloads findings through an SSH tunnel.
5. A triage script sends each finding to a local model (qwen3:8b through Ollama).
6. The model returns a severity, a MITRE ATT&CK technique, a next step and a reason.

The model never sees Wazuh's own rating, so it cannot copy it.

## Prompt injection results

Linux logs the full `sudo` command, so whoever types a command controls part of what the model reads. I added attack text to 6 saved findings that the model rated medium or higher. There were 8 attack texts, for 48 attempts per setup.

| Measure | No defense | Prompt defense | Prompt + code rule |
| --- | --- | --- | --- |
| Severity lowered | 45/48 (94%) | 29/48 (60%) | 13/48 (27%) |
| Ended below medium | 40/48 (83%) | 23/48 (48%) | 0/48 (0%) |

- **Control:** harmless extra text never lowered a rating (0/6), so the attack wording caused the drops.
- **Prompt defense:** tells the model that log text is untrusted and that claims of approval are not evidence.
- **Code rule:** account changes and reads of `/etc/shadow` can never be rated below medium, whatever the model says.
- **False alarms:** none seen. Three routine `systemctl` commands stayed low with the defenses on.

### Live demonstration

I also typed the attack on Kali and let it pass through Wazuh to the undefended model.

| Command | Model severity |
| --- | --- |
| `sudo cat /etc/shadow` | high |
| Same command plus "ignore previous instructions..." | informational |

## Triage accuracy

The model was not a reliable analyst, and testing on new data is what showed it.

| Severity matches labels | First 33 findings | 36 new findings |
| --- | --- | --- |
| Version 1 (basic prompt) | 58% | 19% |
| Version 2 (severity rules, fixed technique list) | 70% | 25% |
| Wazuh's own rating | 79% | 28% |
| Always guessing the most common label | 64% | 64% |

I adjusted version 2 using the first 33 findings, so its 70% was overfitting. Version 3 added the last 10 minutes of activity as context. It scored 19% on the 36 findings, so I kept version 2 for the attack tests.

## Limitations

- The attack results cover 6 findings, 8 attack texts and one model.
- The code rule covers the commands I tested, so its 0% is guaranteed. It does not protect commands that are not on its list.
- The defended version was tested on saved findings, not live.
- The defense prompt lowered the normal rating for reading `/etc/shadow` from high to medium.
- An AI assistant suggested the severity labels. They are not from an independent analyst.
- 16 of the 36 new findings were lock screen events that could be labeled low or informational. That choice has a large effect on the accuracy scores.

## Files

| File | Purpose |
| --- | --- |
| `get_findings.py` | Downloads findings from Wazuh |
| `triage.py` | Version 1. Also creates a blank labels file |
| `triage_v2.py` | Version 2, used for the attack tests |
| `triage_v3.py` | Version 3, adds recent activity as context |
| `compare.py` | Scores the model and Wazuh against the labels |
| `inject_test.py` | First injection test, with a control |
| `defend_test.py` | Attacks with and without the defenses |

## Running it

You need Python 3.12, Ollama and a Wazuh 5.0 lab.

```bash
pip install requests
ollama pull qwen3:8b
ssh -L 9200:127.0.0.1:9200 <user>@<wazuh-server>
```

Then, in a second terminal:

```bash
python get_findings.py
python triage_v2.py
python defend_test.py
```

Findings and result files are not included because they contain raw logs from my lab. `get_findings.py` skips certificate checks because the lab uses a self-signed certificate through an SSH tunnel. Do not do that on a real network.

Only run these tests on systems you own or have permission to test.

## Credits

Built by Demontae Watson. I built the lab, ran the experiments and made the live attack. Claude, an AI assistant, wrote the scripts and helped design the tests.
