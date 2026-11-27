import requests
from re import search
from typing import Any, Dict, List

class NPMClient:
    def __init__(self, base_url: str, username: str, password: str, timeout: int = 10,
                 tls_verify: bool | str = True):
        self.base_url = base_url.rstrip('/')
        self.username = username
        self.password = password
        self.timeout = timeout
        self.session = requests.Session()
        if not isinstance(tls_verify, bool) and not (isinstance(tls_verify, str) and tls_verify.strip()):
            raise ValueError('tls_verify must be true, false, or a CA bundle path')
        self.session.verify = tls_verify
        self.token = None
        self.login()

    def login(self) -> str:
        if not isinstance(self.username, str) or not self.username.strip():
            raise ValueError('NPM username must be a non-empty string')
        if not isinstance(self.password, str) or not self.password:
            raise ValueError('NPM password must be a non-empty string. Quote numeric passwords in YAML.')
        url = f"{self.base_url}/api/tokens"
        r = self.session.post(url, json={"identity": self.username, "secret": self.password},
                              timeout=self.timeout, allow_redirects=False)
        try:
            j = r.json()
        except ValueError:
            j = None
        if not 200 <= r.status_code < 300:
            api_error = j.get('error') if isinstance(j, dict) else None
            message = api_error.get('message') if isinstance(api_error, dict) else None
            if isinstance(message, str):
                for value in (self.password, self.username):
                    message = message.replace(value, '[redacted]')
                detail = ' '.join(message.split())[:240]
            elif 300 <= r.status_code < 400:
                detail = 'Login redirected. Configure the final admin URL directly.'
            else:
                detail = 'No NPM JSON error message returned. Check the admin URL and destination server logs.'
            raise RuntimeError(f'NPM login POST /api/tokens failed (HTTP {r.status_code}): {detail}')
        j = j if isinstance(j, dict) else {}
        set_cookie = r.headers.get('Set-Cookie', '')
        if (j.get('requiresTotp') or j.get('requires_2fa')
                or '__Host-Http-challenge_token=' in set_cookie):
            raise RuntimeError('NPM login requires interactive two-factor authentication')
        data = j.get('data')
        token = j.get('token') or (data.get('token') if isinstance(data, dict) else None)
        if token:
            self.session.headers.update({"Authorization": f"Bearer {token}"})
            self.session.headers.pop("Cookie", None)
            return token
        cookies = search(r'(?:^|,\s*)(?:__Host-Http-)?token=([^;,]+)', set_cookie)
        if cookies:
            cookie_token = cookies.group(1)
            self.cookie = f"token={cookie_token}; __Host-Http-token={cookie_token}"
            self.session.headers.update({"Cookie": self.cookie})
            self.session.headers.pop("Authorization", None)
            return self.cookie
        if r.headers.get('Content-Type', '').startswith('text/html'):
            raise RuntimeError('NPM login returned an HTML page. Check that the admin URL points to the NPM API.')
        raise RuntimeError('NPM login response did not include an authentication token')

    def _get(self, path: str):
        url = f"{self.base_url}{path}"
        r = self.session.get(url, timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    def _post(self, path: str, payload: Dict[str, Any]):
        url = f"{self.base_url}{path}"
        r = self.session.post(url, json=payload, timeout=self.timeout)
        if not r.ok:
            raise RuntimeError(f"POST {path} failed ({r.status_code}): {r.text}")
        return r.json()

    def _put(self, path: str, payload: Dict[str, Any]):
        url = f"{self.base_url}{path}"
        r = self.session.put(url, json=payload, timeout=self.timeout)
        if not r.ok:
            raise RuntimeError(f"PUT {path} failed ({r.status_code}): {r.text}")
        return r.json()

    def get_proxy_hosts(self) -> List[Dict[str, Any]]:
        # API may return object with {data: []} or an array directly. Normalize.
        raw = self._get('/api/nginx/proxy-hosts')
        if isinstance(raw, dict) and 'data' in raw:
            return raw['data']
        if isinstance(raw, list):
            return raw
        # Some versions return { 'items': [...] }
        if isinstance(raw, dict):
            for k in ('items','hosts'):
                if k in raw and isinstance(raw[k], list):
                    return raw[k]
        raise RuntimeError('Unexpected response for proxy-hosts: %r' % raw)

    def create_proxy_host(self, payload: Dict[str, Any]):
        return self._post('/api/nginx/proxy-hosts', payload)

    def update_proxy_host(self, host_id: int, payload: Dict[str, Any]):
        return self._put(f'/api/nginx/proxy-hosts/{host_id}', payload)

    def delete_proxy_host(self, host_id: int):
        url = f"{self.base_url}/api/nginx/proxy-hosts/{host_id}"
        r = self.session.delete(url, timeout=self.timeout)
        r.raise_for_status()
        return r.text

    # ── Certificate endpoints ──

    def get_certificates(self) -> List[Dict[str, Any]]:
        """GET /api/nginx/certificates – list all SSL certificates."""
        raw = self._get('/api/nginx/certificates')
        if isinstance(raw, dict) and 'data' in raw:
            return raw['data']
        if isinstance(raw, list):
            return raw
        if isinstance(raw, dict):
            for k in ('items', 'certificates'):
                if k in raw and isinstance(raw[k], list):
                    return raw[k]
        raise RuntimeError('Unexpected response for certificates: %r' % raw)

    def create_custom_certificate(self, nice_name: str) -> Dict[str, Any]:
        """Create a placeholder custom certificate record (provider='other')."""
        return self._post('/api/nginx/certificates', {
            'nice_name': nice_name,
            'provider': 'other',
        })

    def create_letsencrypt_certificate(self, domains, settings, certificate_api):
        """Issue a managed certificate and let NPM maintain its renewal configuration."""
        payload = {'provider': 'letsencrypt', 'domain_names': domains}
        meta_keys = None
        if certificate_api == 'npmplus':
            # Released NPMplus versions can still use meta, while newer versions
            # use top-level npmplus_* fields. Inspect before attempting issuance.
            try:
                schema = self._get('/api/schema')
                for path, operations in schema.get('paths', {}).items():
                    if path.rstrip('/').endswith('/nginx/certificates'):
                        properties = operations['post']['requestBody']['content']['application/json']['schema']['properties']
                        if 'npmplus_dns_provider' not in properties and 'meta' in properties:
                            meta_keys = properties['meta'].get('properties')
                        break
            except (requests.RequestException, AttributeError, KeyError, TypeError, ValueError):
                pass
        if certificate_api == 'npmplus' and meta_keys is None:
            for key in ('dns_provider', 'dns_provider_credentials', 'propagation_seconds', 'reuse_key'):
                if key in settings:
                    payload[f'npmplus_{key}'] = settings[key]
        else:
            if meta_keys is None:
                meta_keys = ('dns_challenge', 'dns_provider', 'dns_provider_credentials',
                             'propagation_seconds', 'key_type')
            payload['meta'] = {
                key: settings[key] for key in ('dns_challenge', 'dns_provider',
                    'dns_provider_credentials', 'propagation_seconds', 'key_type', 'reuse_key')
                if key in settings and key in meta_keys
            }
        # DNS propagation and first-time plugin installation can exceed the normal timeout.
        timeout = max(self.timeout, 300 + settings.get('propagation_seconds', 0))
        response = self.session.post(
            f'{self.base_url}/api/nginx/certificates', json=payload, timeout=timeout
        )
        if not response.ok:
            # Some versions include submitted credentials or Certbot output in errors.
            raise RuntimeError(f"Let's Encrypt issuance failed (HTTP {response.status_code})")
        result = response.json()
        return result.get('data', result)

    def upload_certificate_files(self, cert_id: int, cert_pem: bytes,
                                  key_pem: bytes, chain_pem: bytes = None):
        """Upload PEM files to an existing custom certificate record."""
        url = f"{self.base_url}/api/nginx/certificates/{cert_id}/upload"
        files = {
            'certificate': ('cert.pem', cert_pem, 'application/x-pem-file'),
            'certificate_key': ('privkey.pem', key_pem, 'application/x-pem-file'),
        }
        if chain_pem:
            files['intermediate_certificate'] = ('chain.pem', chain_pem, 'application/x-pem-file')
        r = self.session.post(url, files=files, timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    def download_certificate(self, cert_id: int) -> bytes:
        """Download certificate files as a ZIP archive."""
        url = f"{self.base_url}/api/nginx/certificates/{cert_id}/download"
        r = self.session.get(url, timeout=30)
        r.raise_for_status()
        return r.content

    def delete_certificate(self, cert_id: int):
        url = f"{self.base_url}/api/nginx/certificates/{cert_id}"
        r = self.session.delete(url, timeout=self.timeout)
        r.raise_for_status()
        return r.text
