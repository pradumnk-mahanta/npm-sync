import unittest
import sys, os
from io import StringIO
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils import (
    set_log_level,
    debug,
    info,
    warn,
    error,
    action_added,
    action_updated,
    action_deleted,
)

class TestLogging(unittest.TestCase):
    def setUp(self):
        self.old_stdout = sys.stdout
        self.old_stderr = sys.stderr
        self.stdout = StringIO()
        self.stderr = StringIO()
        sys.stdout = self.stdout
        sys.stderr = self.stderr

    def tearDown(self):
        sys.stdout = self.old_stdout
        sys.stderr = self.old_stderr
        set_log_level('info')

    def test_log_level_filtering(self):
        set_log_level('warning')
        debug("should not appear")
        info("should not appear")
        warn("should appear")

        out = self.stdout.getvalue()
        self.assertNotIn("should not appear", out)
        self.assertIn("should appear", out)

    def test_timestamps_included(self):
        set_log_level('info')
        info("timestamp check")
        out = self.stdout.getvalue()
        # Formatted as [YYYY-MM-DD HH:MM:SS]
        self.assertRegex(out, r'\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\]')

    def test_error_to_stderr(self):
        set_log_level('error')
        error("critical error message")
        err = self.stderr.getvalue()
        self.assertIn("critical error message", err)

    def test_action_helpers(self):
        set_log_level('info')
        action_added("added.example.com")
        action_updated("updated.example.com")
        action_deleted("deleted.example.com")

        out = self.stdout.getvalue()
        self.assertIn("+ ADDED:", out)
        self.assertIn("~ UPDATED:", out)
        self.assertIn("- DELETED:", out)

if __name__ == '__main__':
    unittest.main()

