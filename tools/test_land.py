#!/usr/bin/env python3
"""Unit checks verifying tools/land.py stays decoupled from retired local causal_check.py."""

import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class LandGateTests(unittest.TestCase):
    def test_land_does_not_invoke_retired_local_causal_check(self):
        with open(os.path.join(ROOT, "tools", "land.py"), "r", encoding="utf-8") as fh:
            src = fh.read()
        self.assertNotIn("test_causal_check.py", src)
        self.assertNotIn("causal_check.py", src)
        self.assertFalse(os.path.exists(os.path.join(ROOT, "tools", "causal_check.py")))


if __name__ == "__main__":
    unittest.main()
