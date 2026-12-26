# passcheck

Offline-first password strength checker for macOS. Python standard library only.

## Supported
macOS Monterey (12) to Tahoe (26), Intel and Apple silicon. Requires Python 3.8+.

## Setup
If `python3` is missing: `xcode-select --install`

    python3 passcheck.py
    python3 passcheck.py --breach   # Have I Been Pwned check
    python3 passcheck.py --json
    python3 -m unittest discover tests

## Security
- Input is hidden, never stored or logged, never taken as a command argument.
- `--breach` sends only the first 5 characters of the SHA-1 hash (k-anonymity).
- Exit codes: 0 strong, 1 weak, 2 empty, 130 cancelled.

## Limitations
The score is a heuristic estimate with a small common-password list, not a guarantee.
Passphrases made of dictionary words may be overrated.

If `--breach` fails with a certificate error on python.org Python, run
`Install Certificates.command` from its Applications folder.
