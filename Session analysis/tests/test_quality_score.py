import unittest

from speed.model import Endpoint, FlowKey, TCPSession
from speed.tcp import compute_quality_metrics


class TestQualityScore(unittest.TestCase):
    def test_quality_score_penalizes_missing_and_retransmits(self):
        a = Endpoint(ip="1.1.1.1", port=1111, ip_bytes=b"\x01\x01\x01\x01")
        b = Endpoint(ip="2.2.2.2", port=2222, ip_bytes=b"\x02\x02\x02\x02")
        key, _flip = FlowKey.canonical(a, b)
        sess = TCPSession(key=key)

        sess.metrics.payload_bytes = 10_000
        sess.metrics.retransmit_bytes = 2_000
        sess.metrics.missing_bytes = 1_000
        sess.metrics.out_of_order_segments = 3
        sess.metrics.handshake_rtt_s = 0.4
        sess.metrics.rtt_samples_s = [0.3, 0.25, 0.2]

        compute_quality_metrics(sess)

        self.assertIsNotNone(sess.metrics.quality_score)
        self.assertLess(sess.metrics.quality_score or 100, 100)
        self.assertIn("missing_bytes", sess.metrics.quality_issues)
        self.assertIn("retransmits", sess.metrics.quality_issues)
        self.assertIn("out_of_order", sess.metrics.quality_issues)

    def test_quality_score_clean_session_is_high(self):
        a = Endpoint(ip="1.1.1.1", port=1111, ip_bytes=b"\x01\x01\x01\x01")
        b = Endpoint(ip="2.2.2.2", port=2222, ip_bytes=b"\x02\x02\x02\x02")
        key, _flip = FlowKey.canonical(a, b)
        sess = TCPSession(key=key)

        sess.metrics.payload_bytes = 1000
        sess.metrics.retransmit_bytes = 0
        sess.metrics.missing_bytes = 0
        sess.metrics.out_of_order_segments = 0
        sess.metrics.handshake_rtt_s = 0.05
        sess.metrics.rtt_samples_s = [0.01, 0.02, 0.03]

        compute_quality_metrics(sess)
        self.assertGreaterEqual(sess.metrics.quality_score or 0, 95)
        self.assertEqual(sess.metrics.quality_issues, [])


if __name__ == "__main__":
    unittest.main()

