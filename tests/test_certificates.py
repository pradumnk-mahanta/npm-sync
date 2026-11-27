import unittest
from unittest.mock import Mock, patch
import io
import zipfile
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from sync import (
    extract_cert_files,
    get_certificates_fingerprint,
    get_hosts_fingerprint,
    prune_certificates,
    sync_certificates,
)
from api import NPMClient
import main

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

    def test_managed_dns_certificate_replaces_custom_mapping_and_is_reused(self):
        source = Mock()
        destination = Mock()
        domains = ['example.com', '*.example.com']
        method = {'dns_challenge': True, 'dns_provider': 'cloudflare', 'propagation_seconds': 30}
        original = {'id': 7, 'provider': 'letsencrypt', 'domain_names': domains, 'meta': method}
        legacy = {'id': 20, 'provider': 'other', 'domain_names': domains}
        managed = {**original, 'id': 42}
        destination.get_certificates.side_effect = [[legacy], [legacy, managed]]
        destination.create_letsencrypt_certificate.return_value = managed
        credentials = {'cloudflare': 'dns_cloudflare_api_token = example'}

        for _ in range(2):
            result = sync_certificates(
                source, destination, mirror=False, src_certs=[original], dns_credentials=credentials
            )
            self.assertEqual(result, {7: 42})
        destination.create_letsencrypt_certificate.assert_called_once_with(
            sorted(domains), {**method, 'dns_provider_credentials': credentials['cloudflare']}, 'npm'
        )
        source.download_certificate.assert_not_called()

    def test_missing_dns_credentials_does_not_import_a_custom_certificate(self):
        destination = Mock()
        destination.get_certificates.return_value = []
        cert = {'id': 7, 'provider': 'letsencrypt', 'domain_names': ['example.com'],
                'meta': {'dns_challenge': True, 'dns_provider': 'cloudflare'}}
        with self.assertRaisesRegex(RuntimeError, 'Configure dns_credentials'):
            sync_certificates(Mock(), destination, src_certs=[cert])
        destination.create_custom_certificate.assert_not_called()
        destination.create_letsencrypt_certificate.assert_not_called()

    def test_npmplus_reuses_certificate_when_disabled_key_reuse_is_omitted(self):
        destination = Mock()
        existing = {'id': 42, 'provider': 'letsencrypt', 'domain_names': ['example.com'],
                    'meta': {'dns_challenge': True, 'dns_provider': 'cloudflare'}}
        destination.get_certificates.return_value = [existing]
        source = {**existing, 'id': 7, 'meta': {**existing['meta'], 'reuse_key': False}}
        mapping = sync_certificates(
            Mock(), destination, mirror=False, src_certs=[source], certificate_api='npmplus'
        )
        self.assertEqual(mapping, {7: 42})
        destination.create_letsencrypt_certificate.assert_not_called()

    def test_npmplus_payload_uses_top_level_dns_fields(self):
        with patch.object(NPMClient, 'login'):
            client = NPMClient('https://destination.example.com', 'user', 'password')
        client.session = Mock()
        client.session.post.return_value.json.return_value = {'id': 42}
        client.create_letsencrypt_certificate(['example.com'], {
            'dns_challenge': True, 'dns_provider': 'cloudflare',
            'propagation_seconds': 30, 'dns_provider_credentials': 'example-token',
        }, 'npmplus')
        client.session.post.assert_called_once_with(
            'https://destination.example.com/api/nginx/certificates',
            json={'provider': 'letsencrypt', 'domain_names': ['example.com'],
                  'npmplus_dns_provider': 'cloudflare', 'npmplus_propagation_seconds': 30,
                  'npmplus_dns_provider_credentials': 'example-token'},
            timeout=330,
        )

    def test_tls_setting_is_applied_before_login(self):
        for verify in (True, False, '/certs/local-ca.pem'):
            with self.subTest(verify=verify), patch.object(
                NPMClient, 'login', autospec=True,
                side_effect=lambda client: self.assertEqual(client.session.verify, verify),
            ):
                NPMClient('https://destination.example.com', 'user', 'password', tls_verify=verify)

    def test_npmplus_issuance_uses_meta_when_advertised_by_installed_schema(self):
        with patch.object(NPMClient, 'login'):
            client = NPMClient('https://destination.example.com', 'user', 'password')
        client.session = Mock()
        client.session.post.return_value.json.return_value = {'id': 42}
        settings = {
            'dns_challenge': True, 'dns_provider': 'cloudflare',
            'dns_provider_credentials': 'example-token', 'propagation_seconds': 30,
            'reuse_key': True,
        }
        request_schema = {'properties': {'meta': {'properties': dict.fromkeys(settings)}}}
        schema = {'paths': {'/nginx/certificates': {'post': {'requestBody': {
            'content': {'application/json': {'schema': request_schema}},
        }}}}}
        with patch.object(client, '_get', return_value=schema) as get:
            client.create_letsencrypt_certificate(['example.com'], settings, 'npmplus')
        get.assert_called_once_with('/api/schema')
        client.session.post.assert_called_once_with(
            'https://destination.example.com/api/nginx/certificates',
            json={'provider': 'letsencrypt', 'domain_names': ['example.com'], 'meta': settings},
            timeout=330,
        )

    def test_login_reports_server_validation_error_without_credentials(self):
        with patch('api.requests.Session') as session:
            response = session.return_value.post.return_value
            response.status_code = 400
            response.json.return_value = {
                'error': {'message': 'Rejected admin@example.com with example-secret'},
            }
            with self.assertRaisesRegex(RuntimeError, r'HTTP 400\): Rejected \[redacted\] with \[redacted\]'):
                NPMClient('https://destination.example.com', 'admin@example.com', 'example-secret')

    def test_non_json_login_error_identifies_admin_endpoint(self):
        with patch('api.requests.Session') as session:
            response = session.return_value.post.return_value
            response.status_code = 400
            response.json.side_effect = ValueError
            with self.assertRaisesRegex(RuntimeError, r'HTTP 400\): No NPM JSON error message'):
                NPMClient('https://destination.example.com', 'user', 'password')

    def test_npmplus_login_accepts_authentication_cookie(self):
        with patch('api.requests.Session') as session:
            response = session.return_value.post.return_value
            response.status_code = 200
            response.json.return_value = {}
            response.headers = {'Set-Cookie': '__Host-Http-token=signed-value; Path=/; Secure; HttpOnly'}
            client = NPMClient('https://destination.example.com', 'user', 'password')
            self.assertIn('__Host-Http-token=signed-value', client.cookie)

    def test_certificate_mirror_preserves_exclusions_and_referenced_certificates(self):
        destination = Mock()
        destination.get_proxy_hosts.return_value = [
            {'domain_names': ['private.internal.example.com'], 'certificate_id': 2},
        ]
        destination.get_certificates.return_value = [
            {'id': 1, 'domain_names': ['excluded.internal.example.com']},
            {'id': 2, 'domain_names': ['shared.example.com']},
            {'id': 3, 'domain_names': ['obsolete.example.com']},
            {'id': 4, 'domain_names': ['active.example.com']},
        ]
        prune_certificates(
            destination, [{'id': 10, 'domain_names': ['active.example.com']}],
            ['*.internal.example.com'],
        )
        destination.delete_certificate.assert_called_once_with(3)

    def test_destinations_apply_overrides_and_retry_independently(self):
        def instance(host, **settings):
            return {'host': host, 'username': 'user', 'password': 'password', **settings}

        config = {
            'source': instance('source'),
            'destinations': [
                instance('first'), instance('second', mirror=False, force_sync=True, exclude_domains=[]),
                instance('third', sync_certificates=False),
            ],
            'sync_certificates': True,
            'exclude_domains': ['excluded.example.com'],
            'interval_hours': 1,
        }
        clients = {name: Mock() for name in ('source', 'first', 'second', 'third')}
        clients['source'].get_proxy_hosts.return_value = []
        clients['source'].get_certificates.return_value = []
        logs = []
        with patch.object(main, 'shutdown', False), patch.object(main, 'load_config', return_value=config), \
                patch.object(main, 'NPMClient', side_effect=lambda host, *_, **options: clients[host]), \
                patch.object(main, 'sync_certificates', side_effect=[{1: 10}, {1: 20}, {1: 21}]), \
                patch.object(main, 'sync_proxy_hosts', side_effect=[None, None, RuntimeError('retry'), None, None]) as hosts, \
                patch.object(main, 'info', side_effect=logs.append), patch.object(main, 'warn', side_effect=logs.append), \
                patch.object(main, 'prune_certificates') as prune, patch.object(main.time, 'sleep') as sleep:
            def stop_after_two_cycles(_):
                if sleep.call_count == 721:
                    main.shutdown = True

            sleep.side_effect = stop_after_two_cycles
            main.main()
        calls = hosts.call_args_list
        self.assertEqual([call.args[1] for call in calls], [
            clients[name] for name in ('first', 'second', 'third', 'second', 'third')
        ])
        self.assertEqual([call.kwargs['cert_id_map'] for call in calls], [{1: 10}, {1: 20}, None, {1: 21}, None])
        self.assertEqual(calls[0].kwargs['exclude_domains'], ['excluded.example.com'])
        self.assertEqual(calls[1].kwargs['exclude_domains'], [])
        self.assertFalse(calls[1].kwargs['mirror'])
        prune.assert_called_once()
        self.assertEqual([line.split(' (')[0] for line in logs if ' summary ' in line][:3], [
            'Destination 1/3 first summary', 'Destination 2/3 second summary', 'Destination 3/3 third summary',
        ])
        self.assertTrue(any('third summary (sync) failed' in line for line in logs))
        self.assertTrue(any('first summary (sync) skipped (source unchanged)' in line for line in logs))


if __name__ == '__main__':
    unittest.main()

