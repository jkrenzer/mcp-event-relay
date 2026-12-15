"""Intended local verification entry point; no external connections."""
import sys
import unittest

if __name__ == "__main__":
    print(sys.version)
    suite = unittest.defaultTestLoader.discover("tests")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
