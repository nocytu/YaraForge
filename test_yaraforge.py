import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from yaraforge import build


class RuleTest(unittest.TestCase):
    def test_common_and_negative(self):
        with TemporaryDirectory() as folder:
            a, b, c = (Path(folder) / n for n in "abc")
            a.write_bytes(b"common marker\0example path\0first only")
            b.write_bytes(b"example path\0common marker")
            c.write_bytes(b"example path")
            rule = build([a, b], [c])
            self.assertIn('"common marker"', rule)
            self.assertNotIn("example path", rule)
            self.assertNotIn("first only", rule)
            with self.assertRaises(ValueError):
                build([a, b], [a])
