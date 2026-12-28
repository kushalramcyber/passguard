# PassGuard — CLI Password Strength & Breach Checker

A lightweight, privacy-first command-line Python utility developed as part of the **SkillMe Cybersecurity Internship**. PassGuard evaluates password strength locally, calculates entropy, flags weak patterns, and safely checks for data breach exposure using **k-Anonymity** via the Have I Been Pwned (HIBP) API—without ever displaying, storing, or transmitting your actual password.

## Legal & Ethical Disclaimer
> **Important:** Scanning, testing, or attacking systems you do not own or do not have explicit written permission to test is illegal. PassGuard is built strictly for educational purposes and local password hygiene evaluation. Never enter real personal, banking, or production passwords during demos, recordings, or screenshots.

---

## Features

### Week 1: Password Strength Rules
- **Hidden Input:** Uses Python's built-in `getpass` module so typed characters are never echoed on screen.
- **Modular Rule Checks:** Independently scores length, lowercase letters, uppercase letters, digits, and special symbols.
- **Actionable Feedback:** Classifies passwords as **Weak**, **Medium**, or **Strong** with clear improvement tips for every missing criterion.

### Week 2: Entropy & Pattern Detection
- **Entropy Estimation:** Calculates password entropy in bits using `length × log₂(pool_size)`.
- **Crack-Time Estimation:** Translates entropy into a plain-English brute-force crack-time estimate (at 1 billion guesses/second).
- **Common Word Detection:** Checks both exact matches and substrings against a local `common.txt` wordlist (case-insensitive).
- **Weak Pattern Flags:** Detects keyboard/sequential patterns (`qwerty`, `1234`), repeated characters (`aaa`, `111`), and calendar years (`19xx`, `20xx`), downgrading the score even for long passwords like `Password2024!`.

### Week 3: Safe Breach Check with k-Anonymity
- **Local SHA-1 Hashing:** Hashes the password locally and splits the uppercase hex digest into a **5-character prefix** and a **35-character suffix**.
- **Privacy-Preserving API Lookup:** Sends **only** the 5-character prefix to `https://api.pwnedpasswords.com/range/<prefix>`. The full hash and password never leave your machine.
- **Offline & Timeout Handling:** Includes request timeouts and graceful `try/except` error handling so the CLI never crashes when offline.
- **Local Prefix Caching (Stretch Goal):** Caches prefix responses in `hibp_cache.json` (git-ignored) to reduce redundant API calls.

---

## Project Structure

```text
passguard/
├── passguard.py        # Main CLI application (scoring, entropy, patterns, HIBP k-anonymity)
├── test_passguard.py   # Automated pytest suite (12 tests, including mocked network calls)
├── common.txt          # Local list of common passwords and dictionary words
├── README.md           # Project documentation and ethical disclaimer
└── .gitignore          # Excludes venv/ and hibp_cache.json