import unittest

from speed.model import Endpoint, FlowKey, TCPSession, TcpPacket
from speed.tcp import TCP_ACK, compute_rtt_metrics


class TestRttPoints(unittest.TestCase):
    def test_rtt_points_include_ack_timestamp(self):
        a = Endpoint(ip="1.1.1.1", port=1111, ip_bytes=b"\x01\x01\x01\x01")
        b = Endpoint(ip="2.2.2.2", port=2222, ip_bytes=b"\x02\x02\x02\x02")
        key, _flip = FlowKey.canonical(a, b)
        sess = TCPSession(key=key)

        # Data segment a->b (direction 0)
        sess.add(
            TcpPacket(
                ts=1.0,
                direction=0,
                seq=100,
                ack=0,
                flags=0,
                win=0,
                payload=b"hello",
            )
        )
        # ACK b->a (direction 1) acknowledging the 5 bytes
        sess.add(
            TcpPacket(
                ts=1.2,
                direction=1,
                seq=500,
                ack=105,
                flags=TCP_ACK,
                win=0,
                payload=b"",
            )
        )

        compute_rtt_metrics(sess)
        self.assertEqual(len(sess.metrics.rtt_samples_s), 1)
        self.assertEqual(len(sess.metrics.rtt_points), 1)
        ts, rtt = sess.metrics.rtt_points[0]
        self.assertAlmostEqual(ts, 1.2, places=6)
        self.assertAlmostEqual(rtt, 0.2, places=6)


if __name__ == "__main__":
    unittest.main()

