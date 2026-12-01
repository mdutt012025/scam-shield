from scamshield.extract import asks_for_secret_code, extract_entities
from scamshield.patterns import search_patterns
from scamshield.rules import rules_analysis
from scamshield.url_check import check_url


def test_extracts_urls_upi_and_amounts():
    e = extract_entities("Pay ₹7,500 to win.claim@ybl or visit http://sbi-kyc.xyz/login now")
    assert "http://sbi-kyc.xyz/login" in e.urls
    assert "win.claim@ybl" in e.upi_ids
    assert any("7,500" in a for a in e.amounts)


def test_otp_request_vs_warning():
    assert asks_for_secret_code("Please share the OTP you received to stop the transaction")
    assert asks_for_secret_code("jo OTP aaya hai woh turant bataiye")
    assert not asks_for_secret_code("482913 is your OTP. Never share your OTP with anyone.")
    assert not asks_for_secret_code("Do not share this OTP with anyone.")
    assert not asks_for_secret_code("Share OTP 4817 with the delivery agent at the time of delivery.")
    assert not asks_for_secret_code("Share OTP 4821 with your driver to start the trip.")


def test_lookalike_bank_domain_is_risky():
    r = check_url("http://sbi-kyc-update.xyz/login")
    assert r.risk >= 70
    assert any("SBI" in reason for reason in r.reasons)


def test_official_domain_is_clean():
    assert check_url("https://www.hdfcbank.com/personal").risk == 0


def test_shortener_flagged():
    assert check_url("bit.ly/abc123").risk >= 35


def test_pattern_search_finds_digital_arrest():
    top = search_patterns("CBI officer says parcel with drugs linked to my aadhaar, stay on video call")[0]
    assert top.id == "digital_arrest"


def test_rules_engine_flags_scam_and_passes_genuine():
    scam = rules_analysis("Your SBI account will be blocked today. Update KYC at http://sbi-kyc.xyz and share OTP.")
    assert scam.verdict.value == "scam"
    genuine = rules_analysis("Rs 1,250 debited from A/c XX4521 to swiggy@icici. Not you? Call your bank. -SBI")
    assert genuine.verdict.value == "safe"


def test_new_bank_in_domains_are_official():
    assert check_url("https://sbi.bank.in/login").risk == 0
    assert check_url("https://www.hdfc.bank.in").risk == 0
    assert check_url("http://sbi.bank.in.verify-kyc.xyz").risk >= 70  # fake suffix trick still caught


def test_brand_inside_unrelated_word_is_not_lookalike():
    assert check_url("https://taxisbooking.com").risk < 35
    assert check_url("http://onlinesbi-kyc.xyz").risk >= 70


def test_upi_pin_to_receive_money_is_a_secret_code_ask():
    assert asks_for_secret_code("Scan this QR code and enter UPI PIN to receive the refund")
    assert not asks_for_secret_code("Enter OTP 123456 to log in. Do not share it with anyone.")
    assert not asks_for_secret_code("Never enter your UPI PIN to receive money.")


def test_filler_words_do_not_match_scam_patterns():
    alert = "Rs 1,250.00 debited from A/c XX4521 on 28-11-26 to VPA swiggy@icici. Not you? Call 18002586161 - SBI"
    assert search_patterns(alert) == []


def test_personal_mobile_number_is_flagged_but_toll_free_is_not():
    scam = rules_analysis("Your Jio SIM KYC is pending. Call our KYC executive on 9123456780 immediately.")
    assert any(f.category == "personal_number" for f in scam.red_flags)
    alert = rules_analysis("Rs 500 debited from A/c XX4521. Not you? Call 18002586161 - SBI")
    assert not any(f.category == "personal_number" for f in alert.red_flags)


def test_hinglish_money_request_to_a_personal_number():
    a = rules_analysis("Bhai main hospital mein hoon, urgent 10000 chahiye, is number pe GPay kar do 9871234560")
    assert a.verdict.value in {"suspicious", "scam"}
    assert {"payment_demand", "personal_number"} <= {f.category for f in a.red_flags}


def test_genuine_alert_formats_raise_no_rules_flags():
    for text in [
        "Rs 1,250.00 debited from A/c XX4521 on 01-Dec-26 to VPA swiggy@icici. Not you? Call 1800-1234 to block. -SBI",
        "Rs.499 spent on HDFC Bank Card x1234 at AMAZON on 2026-12-01. Not you? Call 18002586161",
        "Your A/c XXXXX7890 is credited with INR 25,000.00 on 30-11-26 by NEFT. Avl Bal INR 41,220.50 -Axis Bank",
    ]:
        assert rules_analysis(text).red_flags == [], text
