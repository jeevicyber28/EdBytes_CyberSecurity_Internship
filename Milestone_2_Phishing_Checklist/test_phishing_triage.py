import unittest
from phishing_triage import analyze_message, inspect_url


class TestPhishingTriage(unittest.TestCase):
    def test_synthetic_credential_lure_flags_indicators(self):
        res = analyze_message(
            subject="Urgent campus notice",
            body="Reset your password immediately via the link below.",
            urls=["http://college-login.example.invalid/login"],
        )
        self.assertEqual(res["verdict"], "review_out_of_band")
        self.assertGreaterEqual(res["indicator_count"], 3)

    def test_risky_attachment_flagged(self):
        res = analyze_message(
            subject="Invoice",
            body="See attached file.",
            attachments=["invoice_2026.docm"],
        )
        self.assertEqual(res["verdict"], "review_out_of_band")
        self.assertTrue(any("attachment" in item for item in res["indicators"]))

    def test_ip_literal_url_flagged(self):
        flags = inspect_url("http://192.0.2.10/login")
        self.assertTrue(any("raw IP literal" in f for f in flags))

    def test_ordinary_https_notice_has_no_red_flags(self):
        res = analyze_message(
            subject="Semester timetable posted",
            body="Check the official notice board on campus.",
            urls=["https://portal.university.edu/timetable"],
        )
        self.assertEqual(res["verdict"], "no_obvious_red_flags")
        self.assertEqual(res["indicator_count"], 0)

    def test_at_symbol_in_query_is_not_flagged_as_userinfo_while_netloc_is(self):
        query_flags = inspect_url("https://portal.university.edu/profile?email=student@university.edu")
        self.assertFalse(any("userinfo" in f for f in query_flags))

        userinfo_flags = inspect_url("https://bank.com@evil.example/login")
        self.assertTrue(any("userinfo" in f for f in userinfo_flags))

        trailing_dot_res = analyze_message(
            subject="Document",
            body="Attached.",
            attachments=["report.exe."],
        )
        self.assertEqual(trailing_dot_res["verdict"], "review_out_of_band")

    def test_handles_none_fields_and_fqdn_trailing_dot(self):
        self.assertTrue(any("missing or unparseable hostname" in f for f in inspect_url(None)))
        self.assertTrue(any("reserved/unverified synthetic domain" in f for f in inspect_url("https://evil.example./login")))
        clean_res = analyze_message(subject=None, body=None, urls=[None], attachments=[None])
        self.assertEqual(clean_res["verdict"], "no_obvious_red_flags")
        flagged_res = analyze_message(subject=None, body=None, urls=["https://evil.example./login"])
        self.assertEqual(flagged_res["verdict"], "review_out_of_band")

    def test_flags_dangerous_uri_schemes_and_bidi_spoofing_attachments(self):
        self.assertTrue(any("dangerous non-HTTP URI scheme" in f for f in inspect_url("javascript:alert(1)")))
        self.assertTrue(any("dangerous non-HTTP URI scheme" in f for f in inspect_url("data:text/html,<script>1</script>")))
        rlo_res = analyze_message(subject="Invoice", body="Open", attachments=["invoice\u202efd.exe"])
        self.assertEqual(rlo_res["verdict"], "review_out_of_band")
        self.assertTrue(any("bidirectional override" in item for item in rlo_res["indicators"]))


if __name__ == "__main__":
    unittest.main()
