import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from passcheck import analyze


class AnalyzeTests(unittest.TestCase):
    def test_common(self):
        self.assertEqual(analyze("password")["score"], 0)
        self.assertEqual(analyze("P@ssw0rd123!")["score"], 0)

    def test_short(self):
        self.assertLess(analyze("aB3$x")["score"], 3)

    def test_strong(self):
        self.assertEqual(analyze("vT9#qLm2!zRw8@Kp")["score"], 4)


if __name__ == "__main__":
    unittest.main()
