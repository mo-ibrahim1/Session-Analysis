import unittest

from speed.graphdata import (
    histogram,
    percentile,
    rolling_median,
    rtt_series_ms,
    session_metric_value,
    throughput_buckets,
    top_sessions,
)
from speed.model import Endpoint, FlowKey, TCPSession, TcpPacket
from speed.tcp import compute_rtt_metrics


class TestGraphData(unittest.TestCase):
    def _session(self) -> TCPSession:
        a = Endpoint(ip="1.1.1.1", port=1111, ip_bytes=b"\x01\x01\x01\x01")
        b = Endpoint(ip="2.2.2.2", port=2222, ip_bytes=b"\x02\x02\x02\x02")
        key, _flip = FlowKey.canonical(a, b)
        return TCPSession(key=key)

    def test_rolling_median(self):
        self.assertEqual(rolling_median([1.0, 100.0, 2.0], 3), [2.0, 2.0, 2.0])

    def test_percentile(self):
        self.assertAlmostEqual(percentile([0.0, 10.0], 50.0) or 0.0, 5.0, places=6)

    def test_histogram_basic(self):
        h = histogram([1.0, 2.0, 3.0, 4.0], bins=2)
        self.assertEqual(len(h.counts), 2)
        self.assertEqual(sum(h.counts), 4)

    def test_rtt_series_ms_from_rtt_points(self):
        sess = self._session()
        sess.add(TcpPacket(ts=1.0, direction=0, seq=100, ack=0, flags=0, win=0, payload=b"hello"))
        sess.add(TcpPacket(ts=1.2, direction=1, seq=500, ack=105, flags=0x10, win=0, payload=b""))
        compute_rtt_metrics(sess)
        series = rtt_series_ms(sess)
        self.assertEqual(len(series), 1)
        t, rtt_ms = series[0]
        self.assertAlmostEqual(t, 0.2, places=6)
        self.assertAlmostEqual(rtt_ms, 200.0, places=6)

    def test_throughput_buckets(self):
        sess = self._session()
        sess.add(TcpPacket(ts=1.0, direction=0, seq=1, ack=0, flags=0, win=0, payload=b"a" * 10))
        sess.add(TcpPacket(ts=1.1, direction=0, seq=2, ack=0, flags=0, win=0, payload=b"b" * 10))
        sess.add(TcpPacket(ts=1.3, direction=1, seq=3, ack=0, flags=0, win=0, payload=b"c" * 5))
        rows = throughput_buckets(sess, bucket_s=0.25)
        self.assertTrue(rows)
        self.assertEqual(sum(b0 for _t, b0, _b1 in rows), 20)
        self.assertEqual(sum(b1 for _t, _b0, b1 in rows), 5)

    def test_top_sessions_metric_value(self):
        s1 = self._session()
        s1.metrics.payload_bytes = 1000
        s1.metrics.retransmit_bytes = 100

        s2 = self._session()
        s2.metrics.payload_bytes = 1000
        s2.metrics.retransmit_bytes = 300

        top = top_sessions([s1, s2], metric="retransmit_bytes", n=1)
        self.assertEqual(len(top), 1)
        self.assertEqual(top[0][1], 300.0)
        self.assertEqual(session_metric_value(s1, "retransmit_ratio_pct"), 10.0)


if __name__ == "__main__":
    unittest.main()
