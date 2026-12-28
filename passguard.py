import getpass
import hashlib
import json
import math
import os
import re
import string
import requests

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"
CACHE_FILE = "hibp_cache.json"

KEYBOARD_SEQUENCES = [
    "qwerty", "asdfgh", "zxcvbn", "12345", "1234", "2345", "3456",
    "4567", "5678", "6789", "0123", "abcd", "bcde", "cdef", "qazwsx",
]


def check_length(pw: str) -> tuple[int, str | None]:
    if len(pw) >= 12:
        return 2, None
    elif len(pw) >= 8:
        return 1, "Increase length to at least 12 characters for better security."
    return 0, "Password is too short. Use at least 8-12 characters."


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


def calculate_entropy(pw: str) -> float:
    if not pw:
        return 0.0
    pool_size = 0
    if any(c.islower() for c in pw):
        pool_size += 26
    if any(c.isupper() for c in pw):
        pool_size += 26
    if any(c.isdigit() for c in pw):
        pool_size += 10
    if any(c in string.punctuation for c in pw):
        pool_size += len(string.punctuation)
    if any(c.isspace() for c in pw):
        pool_size += 1
    if pool_size == 0:
        return 0.0
    return round(len(pw) * math.log2(pool_size), 2)


def estimate_crack_time(entropy_bits: float, guesses_per_sec: float = 1e9) -> str:
    if entropy_bits <= 0:
        return "Instant"
    seconds = (2 ** entropy_bits) / guesses_per_sec
    if seconds < 1:
        return "Less than a second"
    elif seconds < 60:
        return f"{seconds:.1f} seconds"
    elif seconds < 3600:
        return f"{seconds / 60:.1f} minutes"
    elif seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    elif seconds < 31536000:
        return f"{seconds / 86400:.1f} days"
    elif seconds < 31536000 * 1000:
        return f"{seconds / 31536000:.1f} years"
    return "Centuries+"


def load_common_words(filepath: str = "common.txt") -> set[str]:
    if not os.path.exists(filepath):
        return set()
    with open(filepath, "r", encoding="utf-8") as file:
        return {line.strip().lower() for line in file if line.strip()}


def detect_common_word(pw: str, common_words: set[str] | None = None) -> tuple[bool, bool, str | None]:
    words = common_words if common_words is not None else load_common_words()
    pw_lower = pw.lower()
    if pw_lower in words:
        return True, True, pw_lower
    for word in words:
        if len(word) >= 4 and word in pw_lower:
            return False, True, word
    return False, False, None


def detect_patterns(pw: str) -> list[str]:
    flags = []
    pw_lower = pw.lower()

    for seq in KEYBOARD_SEQUENCES:
        if seq in pw_lower or seq[::-1] in pw_lower:
            flags.append(f"Avoid keyboard or sequential pattern ('{seq}').")
            break

    if re.search(r"(.)\1{2,}", pw):
        flags.append("Avoid repeated characters (e.g., 'aaa', '111').")

    if re.search(r"(19\d{2}|20\d{2})", pw):
        flags.append("Avoid including years (e.g., 2004, 2024).")

    return flags


def hash_password_sha1(pw: str) -> tuple[str, str]:
    """Returns (prefix, suffix) of the uppercase SHA-1 hash."""
    full_hash = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    return full_hash[:5], full_hash[5:]


def _load_cache(cache_file: str = CACHE_FILE) -> dict:
    if not os.path.exists(cache_file):
        return {}
    try:
        with open(cache_file, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}


def _save_cache(cache: dict, cache_file: str = CACHE_FILE) -> None:
    try:
        with open(cache_file, "w", encoding="utf-8") as f:
            json.dump(cache, f)
    except OSError:
        pass


def check_pwned_password(
    pw: str,
    timeout: int = 5,
    use_cache: bool = True,
    cache_file: str = CACHE_FILE,
) -> tuple[int | None, str]:
    """
    Checks if a password appears in known breaches using k-Anonymity.
    Returns (breach_count, status_message). breach_count is None on network error.
    """
    prefix, suffix = hash_password_sha1(pw)
    response_text = None

    if use_cache:
        cache = _load_cache(cache_file)
        if prefix in cache:
            response_text = cache[prefix]

    if response_text is None:
        url = f"{HIBP_RANGE_URL}{prefix}"
        try:
            res = requests.get(url, timeout=timeout)
            res.raise_for_status()
            response_text = res.text
            if use_cache:
                cache = _load_cache(cache_file)
                cache[prefix] = response_text
                _save_cache(cache, cache_file)
        except requests.Timeout:
            return None, "Breach check skipped: Request timed out. Please try again."
        except requests.RequestException:
            return None, "Breach check skipped: Unable to reach HIBP API (check your internet)."

    for line in response_text.splitlines():
        if ":" not in line:
            continue
        hash_suffix, count_str = line.split(":", 1)
        if hash_suffix.strip().upper() == suffix:
            count = int(count_str.strip())
            return count, f"Found in {count:,} known data breaches! Do NOT use this password."

    return 0, "Not found in known data breaches."


def evaluate_password(pw: str, common_words: set[str] | None = None) -> dict:
    if not pw:
        return {
            "rating": "Weak",
            "score": 0,
            "entropy": 0.0,
            "crack_time": "Instant",
            "warnings": [],
            "tips": ["Password cannot be empty."],
        }

    entropy = calculate_entropy(pw)
    crack_time = estimate_crack_time(entropy)

    exact_common, has_common_word, matched_word = detect_common_word(pw, common_words)
    if exact_common:
        return {
            "rating": "Weak",
            "score": 0,
            "entropy": entropy,
            "crack_time": "Instant (common password)",
            "warnings": [f"Exact match with common password '{matched_word}'."],
            "tips": ["This is a very common password. Choose something unique."],
        }

    checks = [
        check_length(pw),
        check_lowercase(pw),
        check_uppercase(pw),
        check_digits(pw),
        check_symbols(pw),
    ]
    total_score = sum(score for score, _ in checks)
    tips = [tip for _, tip in checks if tip is not None]

    warnings = []
    if has_common_word:
        warnings.append(f"Contains common word '{matched_word}'.")
        total_score -= 2

    pattern_warnings = detect_patterns(pw)
    if pattern_warnings:
        warnings.extend(pattern_warnings)
        total_score -= len(pattern_warnings)

    total_score = max(0, total_score)

    if total_score <= 2:
        rating = "Weak"
    elif total_score <= 4:
        rating = "Medium"
    else:
        rating = "Strong"

    return {
        "rating": rating,
        "score": total_score,
        "entropy": entropy,
        "crack_time": crack_time,
        "warnings": warnings,
        "tips": tips,
    }


def main():
    print("=== PassGuard v3: Entropy, Patterns & k-Anonymity Breach Checker ===")
    print("Note: Input is hidden. Only the first 5 chars of the SHA-1 hash are sent to HIBP.\n")

    password = getpass.getpass("Enter a password to test: ")
    result = evaluate_password(password)

    print(f"\nStrength Rating   : {result['rating']} ({result['score']}/6)")
    print(f"Estimated Entropy : {result['entropy']} bits")
    print(f"Est. Crack Time   : {result['crack_time']} (at 1B guesses/sec)")

    breach_count, breach_msg = check_pwned_password(password)
    prefix, _ = hash_password_sha1(password)
    print(f"SHA-1 Prefix Sent : {prefix} (k-Anonymity)")
    print(f"Breach Check      : {breach_msg}")

    if result["warnings"]:
        print("\nPattern / Common Word Warnings:")
        for w in result["warnings"]:
            print(f"  [!] {w}")

    if result["tips"]:
        print("\nImprovement Tips:")
        for tip in result["tips"]:
            print(f"  - {tip}")

    if not result["warnings"] and not result["tips"] and breach_count == 0:
        print("\nGreat job! Your password is strong and has no known breach exposure.")


if __name__ == "__main__":
    main()
