"""Live integration test against servers configured in config.yml.

Skips gracefully if config.yml does not exist or if credentials are invalid.
"""
import unittest
import os, sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import yaml
from api import NPMClient
from sync import (
    should_exclude,
    get_certificates_fingerprint,
    get_hosts_fingerprint,
)

CONFIG_PATH = os.environ.get('NPM_SYNC_CONFIG', 'config.yml')

def load_live_config():
    if not os.path.exists(CONFIG_PATH):
        return None
    try:
        with open(CONFIG_PATH, 'r') as f:
            return yaml.safe_load(f)
    except Exception:
        return None

class TestLiveSync(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = load_live_config()
        if not cls.cfg or not cls.cfg.get('source'):
            raise unittest.SkipTest("No valid config.yml found; skipping live integration tests.")

        cls.src_cfg = cls.cfg['source']
        try:
            cls.src_client = NPMClient(
                cls.src_cfg['host'],
                cls.src_cfg['username'],
                cls.src_cfg['password'],
                tls_verify=cls.src_cfg.get('tls_verify', True),
            )
        except Exception as e:
            raise unittest.SkipTest(f"Could not connect to source ({cls.src_cfg.get('host')}): {e}")

    def test_source_login_and_fetch_hosts(self):
        hosts = self.src_client.get_proxy_hosts()
        self.assertIsInstance(hosts, list)
        self.assertGreater(len(hosts), 0)

    def test_source_fetch_certificates(self):
        certs = self.src_client.get_certificates()
        self.assertIsInstance(certs, list)

    def test_exclusion_filters_applied_to_source(self):
        excludes = self.cfg.get('exclude_domains', [])
        if not excludes:
            self.skipTest("No exclude_domains specified in config.yml")

        hosts = self.src_client.get_proxy_hosts()
        excluded_count = 0
        retained_count = 0
        for h in hosts:
            domains = h.get('domain_names', [])
            if should_exclude(domains, excludes):
                excluded_count += 1
            else:
                retained_count += 1

        self.assertGreaterEqual(excluded_count, 0)
        self.assertGreater(retained_count, 0)

    def test_fingerprints_generated(self):
        hosts = self.src_client.get_proxy_hosts()
        certs = self.src_client.get_certificates()
        excludes = self.cfg.get('exclude_domains', [])

        h_fp = get_hosts_fingerprint(hosts, excludes)
        c_fp = get_certificates_fingerprint(certs, excludes)

        self.assertEqual(len(h_fp), 64)
        self.assertEqual(len(c_fp), 64)

if __name__ == '__main__':
    unittest.main()

