#!/usr/bin/env python3
"""passcheck: offline-first password strength checker (Python 3.8+, stdlib only)."""
import argparse
import getpass
import hashlib
import json
import math
import re
import sys
import urllib.request

COMMON = {
    "password", "123456", "123456789", "12345678", "qwerty", "abc123",
    "password1", "111111", "iloveyou", "admin", "welcome", "monkey",
    "letmein", "dragon", "football", "sunshine", "princess", "qwerty123",
}
SEQUENCES = ("abcdefghijklmnopqrstuvwxyz", "0123456789",
             "qwertyuiop", "asdfghjkl", "zxcvbnm")
LEET = str.maketrans("@4310$57!", "aaeiossti")
LABELS = ("Very weak", "Weak", "Fair", "Strong", "Very strong")


def has_sequence(text):
    for seq in SEQUENCES:
        for s in (seq, seq[::-1]):
            if any(s[i:i + 4] in text for i in range(len(s) - 3)):
                return True
    return False


def analyze(password):
    """Return score (0-4), label, estimated bits and tips."""
    pools = [(r"[a-z]", 26), (r"[A-Z]", 26), (r"[0-9]", 10),
             (r"[^a-zA-Z0-9]", 33)]
    pool = sum(size for rx, size in pools if re.search(rx, password))
    bits = len(password) * math.log2(pool) if pool else 0.0
    tips = []
    lower = password.lower()
    base = re.sub(r"[\d\W_]+$", "", lower).translate(LEET)

    if len(password) < 12:
        tips.append("Use at least 12 characters; 16+ is better.")
        bits = min(bits, 49)
    if lower in COMMON or base in COMMON:
        tips.append("Based on a very common password.")
        bits = min(bits, 10)
    if re.search(r"(.)\1\1", password):
        tips.append("Avoid repeated characters like 'aaa'.")
        bits *= 0.75
    if password and len(set(password)) <= len(password) // 3:
        tips.append("Too few different characters.")
        bits *= 0.6
    if has_sequence(lower):
        tips.append("Avoid sequences like 'abcd', '1234' or 'qwer'.")
        bits *= 0.7
    if re.search(r"(19|20)\d\d", password):
        tips.append("Avoid years and birth dates.")
        bits *= 0.85

    score = sum(bits >= limit for limit in (28, 45, 60, 80))
    return {"score": score, "label": LABELS[score],
            "bits": round(bits, 1), "tips": tips}


def pwned_count(password, timeout=8):
    """Have I Been Pwned k-anonymity: only 5 hash characters are sent."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    req = urllib.request.Request(
        "https://api.pwnedpasswords.com/range/" + prefix,
        headers={"User-Agent": "passcheck", "Add-Padding": "true"})
    with urllib.request.urlopen(req, timeout=timeout) as res:
        for line in res.read().decode().splitlines():
            found, _, count = line.partition(":")
            if found == suffix:
                return int(count)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Password strength checker")
    parser.add_argument("--breach", action="store_true",
                        help="also check known data breaches (needs internet)")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args(argv)

    # Never accept the password as an argument: it would leak into shell history.
    try:
        password = getpass.getpass("Password (hidden): ")
    except (KeyboardInterrupt, EOFError):
        print()
        return 130
    if not password:
        print("No password entered.", file=sys.stderr)
        return 2

    result = analyze(password)
    if args.breach:
        try:
            count = pwned_count(password)
            result["breach_count"] = count
            if count:
                result.update(score=0, label=LABELS[0])
                result["tips"].insert(0, "Found in breaches. Do not use it.")
        except (OSError, ValueError) as err:
            result["breach_error"] = str(err)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        bar = "#" * (result["score"] + 1) + "-" * (4 - result["score"])
        print("Strength: [{}] {}".format(bar, result["label"]))
        print("Estimated bits: {}".format(result["bits"]))
        if "breach_count" in result:
            print("Seen in breaches: {}".format(result["breach_count"]))
        if "breach_error" in result:
            print("Breach check failed: " + result["breach_error"])
        for tip in result["tips"]:
            print(" - " + tip)
    return 0 if result["score"] >= 3 else 1


if __name__ == "__main__":
    sys.exit(main())
