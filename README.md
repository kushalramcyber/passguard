# PassGuard — CLI Password Strength & Pattern Checker

A lightweight command-line Python utility developed for the SkillMe Cybersecurity Internship.

## Legal & Ethical Disclaimer
> **Important:** Scanning, testing, or attacking systems you do not own or do not have explicit written permission to test is illegal. This tool runs strictly locally for educational purposes. Never enter real personal or production passwords during demos.

## Features
- **Hidden Input:** Uses `getpass.getpass()` so characters are never echoed.
- **Modular Rules (Week 1):** Evaluates length, uppercase, lowercase, digits, and symbols.
- **Entropy & Crack-Time Estimation (Week 2):** Calculates `length * log2(pool_size)` in bits and estimates brute-force crack time at 1B guesses/sec.
- **Common Word & Pattern Detection (Week 2):** Checks `common.txt` (exact & substring), keyboard sequences (`qwerty`, `1234`), repeated characters (`aaa`), and years (`2004`, `2024`).
- **Automated Tests (Week 2):** 10 unit tests with `pytest`.

## How to Run
```bash
python3 -m venv venv
source venv/bin/activate
pip install pytest
python3 passguard.py
pytest -v