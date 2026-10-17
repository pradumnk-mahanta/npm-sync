import unittest
import io
import zipfile
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from sync import (
    extract_cert_files,
    get_certificates_fingerprint,
    get_hosts_fingerprint,
)

class TestCertificates(unittest.TestCase):
    def _create_zip(self, file_dict):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w') as zf:
            for name, content in file_dict.items():
                zf.writestr(name, content)
        return buf.getvalue()

    def test_extract_standard_names(self):
        zip_bytes = self._create_zip({
            'cert.pem': b'CERT_DATA',
            'privkey.pem': b'KEY_DATA',
            'chain.pem': b'CHAIN_DATA',
        })
        files = extract_cert_files(zip_bytes)
        self.assertEqual(files.get('cert'), b'CERT_DATA')
        self.assertEqual(files.get('key'), b'KEY_DATA')
        self.assertEqual(files.get('chain'), b'CHAIN_DATA')

    def test_extract_numeric_suffix_names(self):
        # NPM/NPMPlus often outputs fullchain72.pem, privkey72.pem
        zip_bytes = self._create_zip({
            'fullchain72.pem': b'FULLCHAIN_DATA',
            'privkey72.pem': b'KEY_DATA',
        })
        files = extract_cert_files(zip_bytes)
        self.assertEqual(files.get('cert'), b'FULLCHAIN_DATA')
        self.assertEqual(files.get('key'), b'KEY_DATA')

    def test_certificates_fingerprint_stability(self):
        certs = [{
            'id': 1,
            'domain_names': ['example.com', '*.example.com'],
            'expires_on': '2026-12-01 00:00:00',
            'modified_on': '2026-09-01 00:00:00',
            'nice_name': 'example.com wildcard',
        }]
        fp1 = get_certificates_fingerprint(certs)
        fp2 = get_certificates_fingerprint(certs)
        self.assertEqual(fp1, fp2)

    def test_certificates_fingerprint_renewal_detection(self):
        certs_v1 = [{
            'id': 1,
            'domain_names': ['example.com'],
            'expires_on': '2026-10-01 00:00:00',
            'modified_on': '2026-07-01 00:00:00',
        }]
        certs_v2 = [{
            'id': 1,
            'domain_names': ['example.com'],
            'expires_on': '2027-01-01 00:00:00',  # Renewed!
            'modified_on': '2026-10-01 00:00:00',
        }]
        fp1 = get_certificates_fingerprint(certs_v1)
        fp2 = get_certificates_fingerprint(certs_v2)
        self.assertNotEqual(fp1, fp2)

    def test_certificates_fingerprint_respects_exclusions(self):
        certs = [
            {'id': 1, 'domain_names': ['keep.com']},
            {'id': 2, 'domain_names': ['test-x.itryto.win']},
        ]
        fp1 = get_certificates_fingerprint(certs, exclude_domains=['*-x.itryto.win'])
        # Modifying the excluded certificate should NOT change the fingerprint
        certs[1]['expires_on'] = '2099-01-01 00:00:00'
        fp2 = get_certificates_fingerprint(certs, exclude_domains=['*-x.itryto.win'])
        self.assertEqual(fp1, fp2)

    def test_hosts_fingerprint_change_detection(self):
        hosts_v1 = [{
            'id': 1,
            'domain_names': ['app.example.com'],
            'forward_host': '192.168.1.10',
            'forward_port': 8080,
            'forward_scheme': 'http',
        }]
        hosts_v2 = [{
            'id': 1,
            'domain_names': ['app.example.com'],
            'forward_host': '192.168.1.20',  # Changed host!
            'forward_port': 8080,
            'forward_scheme': 'http',
        }]
        fp1 = get_hosts_fingerprint(hosts_v1)
        fp2 = get_hosts_fingerprint(hosts_v2)
        self.assertNotEqual(fp1, fp2)

if __name__ == '__main__':
    unittest.main()

