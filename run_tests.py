#!/usr/bin/env python3
"""npm-sync Test Runner.

Usage:
    python run_tests.py           # Run all unit tests (fast, no credentials needed)
    python run_tests.py --live    # Run unit tests + live integration tests against config.yml
"""
import sys
import unittest

def main():
    include_live = '--live' in sys.argv
    loader = unittest.TestLoader()

    # Discover tests in tests/ directory
    if include_live:
        suite = loader.discover('tests', pattern='test_*.py')
        print("Running all tests (including live tests against config.yml)...")
    else:
        suite = unittest.TestSuite()
        suite.addTests(loader.loadTestsFromName('tests.test_exclusion'))
        suite.addTests(loader.loadTestsFromName('tests.test_payload'))
        suite.addTests(loader.loadTestsFromName('tests.test_certificates'))
        suite.addTests(loader.loadTestsFromName('tests.test_logging'))
        print("Running unit tests (use --live to include live integration tests)...")

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)

if __name__ == '__main__':
    main()

