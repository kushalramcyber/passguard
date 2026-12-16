import getpass
import os
import string


def check_length(pw: str) -> tuple[int, str | None]:
    if len(pw) >= 12:
        return 2, None
    elif len(pw) >= 8:
        return 1, "Increase length to at least 12 characters for better security."
    return 0, "Password is too short. Use at least 8–12 characters."


def check_lowercase(pw: str) -> tuple[int, str | None]:
    if any(c.islower() for c in pw):
        return 1, None
    return 0, "Add at least one lowercase letter (a-z)."


def check_uppercase(pw: str) -> tuple[int, str | None]:
    if any(c.isupper() for c in pw):
        return 1, None
    return 0, "Add at least one uppercase letter (A-Z)."


def check_digits(pw: str) -> tuple[int, str | None]:
    if any(c.isdigit() for c in pw):
        return 1, None
    return 0, "Add at least one number (0-9)."


def check_symbols(pw: str) -> tuple[int, str | None]:
    if any(c in string.punctuation for c in pw):
        return 1, None
    return 0, "Add at least one special symbol (e.g., !, @, #, $)."


def is_common_password(pw: str, filepath: str = "common_passwords.txt") -> bool:
    if not os.path.exists(filepath):
        return False
    with open(filepath, "r", encoding="utf-8") as file:
        common = {line.strip().lower() for line in file if line.strip()}
    return pw.lower() in common


def evaluate_password(pw: str) -> tuple[str, int, list[str]]:
    if not pw:
        return "Weak", 0, ["Password cannot be empty."]

    if is_common_password(pw):
        return "Weak", 0, ["This is a very common password. Choose something unique."]

    checks = [
        check_length(pw),
        check_lowercase(pw),
        check_uppercase(pw),
        check_digits(pw),
        check_symbols(pw),
    ]

    total_score = sum(score for score, _ in checks)
    tips = [tip for _, tip in checks if tip is not None]

    if total_score <= 2:
        rating = "Weak"
    elif total_score <= 4:
        rating = "Medium"
    else:
        rating = "Strong"

    return rating, total_score, tips


def main():
    print("=== PassGuard: CLI Password Strength Checker ===")
    print("Note: Input is hidden for your security.\n")

    password = getpass.getpass("Enter a password to test: ")
    rating, score, tips = evaluate_password(password)

    print(f"\nStrength Rating : {rating} ({score}/6)")
    if tips:
        print("Improvement Tips:")
        for tip in tips:
            print(f"  - {tip}")
    else:
        print("Great job! Your password meets all strength criteria.")


if __name__ == "__main__":
    main()
