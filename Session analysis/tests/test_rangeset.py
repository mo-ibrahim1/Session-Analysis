import unittest

from speed.tcp import _RangeSet


class TestRangeSet(unittest.TestCase):
    def test_overlap_and_merge(self):
        rs = _RangeSet()
        self.assertEqual(rs.add(10, 20), 0)
        self.assertEqual(rs.covered_bytes(), 10)
        self.assertEqual(rs.add(15, 25), 5)  # overlap [15,20)
        self.assertEqual(rs.covered_bytes(), 15)
        self.assertEqual(rs.ranges, [(10, 25)])

    def test_disjoint(self):
        rs = _RangeSet()
        rs.add(0, 5)
        rs.add(10, 12)
        self.assertEqual(rs.covered_bytes(), 7)
        self.assertEqual(rs.ranges, [(0, 5), (10, 12)])


if __name__ == "__main__":
    unittest.main()

