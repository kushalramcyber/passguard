from passguard import (
    calculate_entropy,
    detect_patterns,
    evaluate_password,
)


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


def test_medium_password():
    res = evaluate_password("SkyBlue9")
    assert res["rating"] == "Medium"


def test_strong_password():
    res = evaluate_password("V!olet#M0on&R!ver")
    assert res["rating"] == "Strong"
    assert res["score"] == 6
    assert res["warnings"] == []


def test_entropy_calculation_increases_with_complexity():
    low_entropy = calculate_entropy("abcd")
    high_entropy = calculate_entropy("Ab1$Ef2@Gh3!")
    assert high_entropy > low_entropy
    assert low_entropy > 0


def test_long_password_with_patterns_downgraded():
    res = evaluate_password("qwerty123456aaaa2024!")
    assert res["rating"] == "Weak"
    assert len(res["warnings"]) >= 2
