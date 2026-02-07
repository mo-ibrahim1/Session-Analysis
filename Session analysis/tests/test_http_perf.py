import unittest

from speed.http import http_perf_summary, http_transactions
from speed.model import Endpoint, FlowKey, TCPSession, TcpPacket


class TestHttpPerf(unittest.TestCase):
    def test_transactions_pair_and_timing_best_effort(self):
        a = Endpoint(ip="1.1.1.1", port=1111, ip_bytes=b"\x01\x01\x01\x01")
        b = Endpoint(ip="2.2.2.2", port=80, ip_bytes=b"\x02\x02\x02\x02")
        key, _flip = FlowKey.canonical(a, b)
        sess = TCPSession(key=key)

        req = b"GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde"

        sess.add(
            TcpPacket(
                ts=1.0,
                direction=0,
                seq=100,
                ack=0,
                flags=0,
                win=0,
                payload=req,
            )
        )
        sess.add(
            TcpPacket(
                ts=2.0,
                direction=1,
                seq=500,
                ack=0,
                flags=0,
                win=0,
                payload=resp,
            )
        )

        txs = http_transactions(sess)
        self.assertEqual(len(txs), 1)
        t = txs[0]
        self.assertEqual(t.host, "example.com")
        self.assertEqual(t.method, "GET")
        self.assertEqual(t.path, "/hello")
        self.assertEqual(t.status_code, 200)
        self.assertIsNotNone(t.ttfb_s)
        self.assertIsNotNone(t.total_s)
        self.assertAlmostEqual(t.ttfb_s or 0.0, 1.0, places=6)
        self.assertAlmostEqual(t.total_s or 0.0, 1.0, places=6)

        summ = http_perf_summary(txs)
        self.assertEqual(len(summ), 1)
        s = summ[0]
        self.assertEqual(s.count, 1)
        self.assertEqual(s.errors, 0)
        self.assertAlmostEqual(s.p50_ttfb_ms or 0.0, 1000.0, places=3)
        self.assertAlmostEqual(s.p95_ttfb_ms or 0.0, 1000.0, places=3)


if __name__ == "__main__":
    unittest.main()

