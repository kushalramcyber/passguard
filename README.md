# PassGuard — CLI Password Strength Checker

A lightweight command-line Python utility developed for **Week 1** of the SkillMe Cybersecurity Internship. It evaluates password strength locally based on length, character variety, and common-password checks without displaying or storing user input.

## Legal & Ethical Disclaimer
> **Important:** Scanning, testing, or attacking systems you do not own or do not have explicit written permission to test is illegal. This tool is built strictly for educational purposes and runs locally on your own machine to evaluate test passwords. Never enter real personal or production passwords during demos.

## Features
- **Hidden Input:** Uses `getpass.getpass()` so characters are never echoed to the terminal.
- **Modular Checks:** Evaluates length, uppercase, lowercase, digits, and special symbols independently.
- **Actionable Feedback:** Provides targeted tips for every missing security criterion.
- **Common Password Detection:** Flags known weak passwords from `common_passwords.txt` immediately as **Weak**.