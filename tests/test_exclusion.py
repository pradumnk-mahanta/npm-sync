import unittest
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from sync import should_exclude

class TestDomainExclusion(unittest.TestCase):
    def test_empty_exclusion(self):
        self.assertFalse(should_exclude(['example.com'], []))
        self.assertFalse(should_exclude(['sub.example.com'], []))

    def test_exact_match(self):
        patterns = ['internal.example.com']
        self.assertTrue(should_exclude(['internal.example.com'], patterns))
        self.assertFalse(should_exclude(['other.example.com'], patterns))

    def test_wildcard_subdomain(self):
        patterns = ['*.example.com']
        self.assertTrue(should_exclude(['api.example.com'], patterns))
        self.assertTrue(should_exclude(['test.sub.example.com'], patterns))
        self.assertFalse(should_exclude(['example.com'], patterns))
        self.assertFalse(should_exclude(['other.com'], patterns))

    def test_wildcard_prefix(self):
        patterns = ['*-x.itryto.win']
        self.assertTrue(should_exclude(['jellyfin-x.itryto.win'], patterns))
        self.assertTrue(should_exclude(['radarr-x.itryto.win'], patterns))
        self.assertFalse(should_exclude(['jellyfin-a.itryto.win'], patterns))
        self.assertFalse(should_exclude(['radarr.itryto.win'], patterns))

    def test_case_insensitivity(self):
        patterns = ['*.EXAMPLE.COM']
        self.assertTrue(should_exclude(['SUB.example.com'], patterns))
        self.assertTrue(should_exclude(['sub.EXAMPLE.com'], patterns))

    def test_multi_domain_host_exclusion(self):
        patterns = ['*-x.itryto.win']
        # If any domain on the host matches, the whole host is excluded
        self.assertTrue(should_exclude(['jfx.itryto.win', 'jellyfin-x.itryto.win'], patterns))
        self.assertFalse(should_exclude(['jfx.itryto.win', 'jellyfin-a.itryto.win'], patterns))

if __name__ == '__main__':
    unittest.main()

