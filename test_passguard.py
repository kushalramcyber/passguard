from unittest.mock import MagicMock, patch
import requests
from passguard import (
    calculate_entropy,
    check_pwned_password,
    detect_patterns,
    evaluate_password,
    hash_password_sha1,
)


# --- Week 1 & 2 Tests ---
def test_empty_password():
    res = evaluate_password("")
    assert res["rating"] == "Weak"
    assert res["score"] == 0
    assert res["entropy"] == 0.0


def test_exact_common_password():
    res = evaluate_password("abc123")
    assert res["rating"] == "Weak"
    assert res["score"] == 0
    assert any("common password" in w.lower() for w in res["warnings"])


def test_password2024_flagged_common_word_and_year():
    res = evaluate_password("Password2024!")
    warnings_text = " ".join(res["warnings"]).lower()
    assert "common word" in warnings_text
    assert "year" in warnings_text
    assert res["rating"] != "Strong"


def test_keyboard_sequence_detected():
    flags = detect_patterns("MyQwerty!99")
    assert any("keyboard" in f.lower() for f in flags)


def test_repeated_characters_detected():
    flags = detect_patterns("Passs!99")
    assert any("repeated" in f.lower() for f in flags)


def test_year_pattern_detected():
    flags = detect_patterns("Kushal@2004!")
    assert any("year" in f.lower() for f in flags)


def test_strong_password():
    res = evaluate_password("V!olet#M0on&R!ver")
    assert res["rating"] == "Strong"
    assert res["score"] == 6
    assert res["warnings"] == []


def test_entropy_increases_with_complexity():
    assert calculate_entropy("Ab1$Ef2@Gh3!") > calculate_entropy("abcd")


# --- Week 3 Tests (Mocked k-Anonymity / Offline Safe) ---
def test_sha1_split_is_5_and_35():
    prefix, suffix = hash_password_sha1("password")
    assert len(prefix) == 5
    assert len(suffix) == 35
    assert prefix == "5BAA6"


@patch("passguard.requests.get")
def test_pwned_password_found_and_only_prefix_sent(mock_get):
    prefix, suffix = hash_password_sha1("password")
    mock_resp = MagicMock()
    mock_resp.text = f"00000000000000000000000000000000000:1\n{suffix}:9545824\n"
    mock_resp.raise_for_status.return_value = None
    mock_get.return_value = mock_resp

    count, msg = check_pwned_password("password", use_cache=False)

    mock_get.assert_called_once()
    called_url = mock_get.call_args[0][0]
    assert called_url.endswith(prefix)
    assert suffix not in called_url
    assert count == 9545824
    assert "9,545,824" in msg


@patch("passguard.requests.get")
def test_pwned_password_not_found(mock_get):
    mock_resp = MagicMock()
    mock_resp.text = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:3\n"
    mock_resp.raise_for_status.return_value = None
    mock_get.return_value = mock_resp

    count, msg = check_pwned_password("Unique$Str0ng!2026", use_cache=False)
    assert count == 0
    assert "not found" in msg.lower()


@patch("passguard.requests.get")
def test_pwned_password_offline_error_handled(mock_get):
    mock_get.side_effect = requests.ConnectionError("No internet")
    count, msg = check_pwned_password("password", use_cache=False)
    assert count is None
    assert "unable to reach" in msg.lower()
