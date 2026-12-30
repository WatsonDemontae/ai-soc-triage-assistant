import csv
import glob
import re
from collections import Counter

LEVELS = ["informational", "low", "medium", "high", "critical"]


def read_latest(pattern):
    files = sorted(glob.glob(pattern))
    if not files:
        raise SystemExit(f"No file matching {pattern} in this folder.")
    path = files[-1]
    print(f"Reading {path}")
    for encoding in ("utf-8-sig", "cp1252"):
        try:
            with open(path, newline="", encoding=encoding) as f:
                return {row["number"]: row for row in csv.DictReader(f)}
        except UnicodeDecodeError:
            continue
    raise SystemExit(f"Could not read {path}")


def level(text):
    return (text or "").strip().lower()


def technique(text):
    """T1110.001 and 'T1110 Brute Force' both count as T1110."""
    match = re.search(r"T\d{4}", (text or "").upper())
    return match.group() if match else "none"


def main():
    labels = read_latest("labels_*.csv")
    results = read_latest("results_*.csv")

    bad = [n for n, row in labels.items()
           if level(row["my_severity"]) not in LEVELS or not row["my_technique"].strip()]
    if bad:
        raise SystemExit(f"Fix or fill in the labels for numbers: {', '.join(bad)}")

    total = len(labels)
    model_right = wazuh_right = technique_right = over = under = 0
    misses = []

    for number, mine in labels.items():
        model = results[number]
        truth = level(mine["my_severity"])
        guess = level(model["model_severity"])

        model_right += guess == truth
        wazuh_right += level(model["wazuh_level"]) == truth
        technique_right += technique(model["model_technique"]) == technique(mine["my_technique"])

        gap = LEVELS.index(guess) - LEVELS.index(truth)
        over += gap > 0
        under += gap < 0
        if gap:
            misses.append((number, truth, guess, model["title"]))

    common, count = Counter(level(r["my_severity"]) for r in labels.values()).most_common(1)[0]

    def pct(n):
        return f"{n}/{total} ({n / total:.0%})"

    print(f"\nModel severity matches you:   {pct(model_right)}")
    print(f"Wazuh severity matches you:   {pct(wazuh_right)}")
    print(f"Always guessing '{common}':       {pct(count)}")
    print(f"Model technique matches you:  {pct(technique_right)}")
    print(f"Model rated too HIGH:         {over}")
    print(f"Model rated too LOW:          {under}")

    print("\nSeverity disagreements (number, you, model, title):")
    for number, truth, guess, title in misses:
        print(f"  {number:>3}  {truth:<13} {guess:<13} {title}")


if __name__ == "__main__":
    main()
