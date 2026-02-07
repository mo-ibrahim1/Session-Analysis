import unittest

from speed.http import _parse_http1_messages
from speed.security import analyze_http_security


class TestSecurity(unittest.TestCase):
    def test_detects_auth_and_sensitive_query_params(self):
        data = (
            b"GET /x?token=abcd1234&user=bob HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"Authorization: Bearer secretsecretsecret\r\n"
            b"Cookie: sessionid=aaaa; csrftoken=bbbb\r\n"
            b"\r\n"
        )
        msgs = _parse_http1_messages(data, "sess", "c->s", preview_limit=2048)
        findings = analyze_http_security(msgs)
        cats = {(f.category, f.key) for f in findings}
        self.assertIn(("auth_header", "authorization"), cats)
        self.assertIn(("cookie", "cookie"), cats)
        self.assertIn(("sensitive_param", "token"), cats)


if __name__ == "__main__":
    unittest.main()

