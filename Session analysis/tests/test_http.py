import unittest

from speed.http import _parse_http1_messages


class TestHttpParsing(unittest.TestCase):
    def test_request_with_content_length(self):
        data = (
            b"GET /hello HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n"
            b"abcde"
        )
        msgs = _parse_http1_messages(data, "sess", "c->s", preview_limit=2048)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].kind, "request")
        self.assertEqual(msgs[0].body_len, 5)
        self.assertEqual(msgs[0].body_preview, b"abcde")

    def test_response_chunked(self):
        data = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
        )
        msgs = _parse_http1_messages(data, "sess", "s->c", preview_limit=2048)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].kind, "response")
        self.assertEqual(msgs[0].body_preview, b"Wikipedia")
        self.assertEqual(msgs[0].body_len, len(b"Wikipedia"))


if __name__ == "__main__":
    unittest.main()

