import unittest
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from sync import minimal_host_payload

class TestPayloadBuilder(unittest.TestCase):
    def test_basic_payload(self):
        host = {
            'domain_names': ['app.example.com'],
            'forward_scheme': 'https',
            'forward_host': '192.168.1.10',
            'forward_port': 8443,
            'certificate_id': 5,
            'ssl_forced': True,
        }
        payload = minimal_host_payload(host)
        self.assertEqual(payload['domain_names'], ['app.example.com'])
        self.assertEqual(payload['forward_scheme'], 'https')
        self.assertEqual(payload['forward_host'], '192.168.1.10')
        self.assertEqual(payload['forward_port'], 8443)
        self.assertEqual(payload['certificate_id'], 5)
        self.assertTrue(payload['ssl_forced'])
        # access_list_id should be omitted when 0 for NPMPlus schema compatibility
        self.assertNotIn('access_list_id', payload)

    def test_access_list_id_omitted_when_zero(self):
        host = {'access_list_id': 0, 'domain_names': ['example.com']}
        payload = minimal_host_payload(host)
        self.assertNotIn('access_list_id', payload)

    def test_access_list_id_included_when_positive(self):
        host = {'access_list_id': 3, 'domain_names': ['example.com']}
        payload = minimal_host_payload(host)
        self.assertEqual(payload.get('access_list_id'), 3)

    def test_npmplus_fields_preserved(self):
        host = {
            'domain_names': ['npmplus.example.com'],
            'npmplus_http3_support': True,
            'npmplus_proxy_request_buffering': False,
            'npmplus_access_list_type': 'public',
        }
        payload = minimal_host_payload(host)
        self.assertTrue(payload.get('npmplus_http3_support'))
        self.assertFalse(payload.get('npmplus_proxy_request_buffering'))
        self.assertEqual(payload.get('npmplus_access_list_type'), 'public')

if __name__ == '__main__':
    unittest.main()

