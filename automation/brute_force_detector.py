#!/usr/bin/env python3
"""
Simple brute-force detector for `auth.log`-style SSH logs.
Usage: python brute_force_detector.py /path/to/auth.log

The script prints IPs that have more than a threshold of failed attempts within the entire log.
This is intentionally simple for learning and lab use.
"""

import sys
import re
from collections import Counter

FAILED_RE = re.compile(r"Failed password .* from (?P<ip>\d+\.\d+\.\d+\.\d+)")

THRESHOLD = 5  # simple threshold for this exercise


def detect_bruteforce(logpath):
    counts = Counter()
    with open(logpath, "r", encoding="utf-8") as f:
        for line in f:
            m = FAILED_RE.search(line)
            if m:
                counts[m.group("ip")] += 1
    return counts


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python brute_force_detector.py /path/to/auth.log")
        sys.exit(1)
    logpath = sys.argv[1]
    try:
        counts = detect_bruteforce(logpath)
    except FileNotFoundError:
        print(f"File not found: {logpath}")
        sys.exit(2)

    print("Brute-force candidates (threshold: {} failed attempts):".format(THRESHOLD))
    for ip, count in counts.most_common():
        if count >= THRESHOLD:
            print(f"{ip}: {count} failed attempts")
