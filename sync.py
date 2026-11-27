import fnmatch
import hashlib
import io
import time
import zipfile
from collections import Counter
from typing import List, Dict, Any, Optional
from utils import debug, info, action_added, action_updated, action_deleted, warn


# ── Helpers ──

def should_exclude(domain_names: List[str], exclude_patterns: List[str]) -> bool:
    """Return True if ANY domain in *domain_names* matches ANY exclusion pattern.

    Patterns use shell-style wildcards (fnmatch):
        example.com      – exact match
        *.example.com    – any subdomain of example.com
        *internal*       – any domain containing "internal"
    """
    for domain in domain_names:
        for pattern in exclude_patterns:
            if fnmatch.fnmatch(domain.lower(), pattern.lower()):
                return True
    return False


def get_certificates_fingerprint(certs: List[Dict[str, Any]],
                                exclude_domains: Optional[List[str]] = None) -> str:
    """Generate a stable fingerprint hash of source certificates.

    Captures certificate identity, expiration, and challenge settings.
    Excludes certificates matching exclude_domains.
    """
    items = []
    for c in sorted(certs, key=lambda x: x.get('id', 0)):
        domains = c.get('domain_names') or []
        if exclude_domains and should_exclude(domains, exclude_domains):
            continue
        items.append((
            c.get('id'),
            tuple(sorted(d.lower() for d in domains)),
            c.get('expires_on'),
            c.get('modified_on'),
            c.get('nice_name'),
            c.get('provider'),
            sorted(challenge_settings(c).items()),
        ))
    return hashlib.sha256(repr(items).encode('utf-8')).hexdigest()


def get_hosts_fingerprint(hosts: List[Dict[str, Any]],
                          exclude_domains: Optional[List[str]] = None) -> str:
    """Generate a stable fingerprint hash of source proxy hosts.

    Captures domain names and all configuration fields from minimal_host_payload.
    Excludes hosts matching exclude_domains.
    """
    items = []
    for h in sorted(hosts, key=lambda x: x.get('id', 0)):
        names = h.get('domain_names') or []
        if exclude_domains and should_exclude(names, exclude_domains):
            continue
        payload = minimal_host_payload(h)
        stable_tuple = tuple(sorted((k, repr(v)) for k, v in payload.items()))
        items.append((
            h.get('id'),
            tuple(sorted(n.lower() for n in names)),
            h.get('modified_on'),
            stable_tuple,
        ))
    return hashlib.sha256(repr(items).encode('utf-8')).hexdigest()


def extract_cert_files(zip_bytes: bytes) -> Dict[str, bytes]:
    """Extract PEM files from the ZIP archive returned by NPM's download endpoint.

    NPM may name files with a numeric suffix (e.g. ``fullchain72.pem``,
    ``privkey72.pem``).  We match by prefix to handle all variants.

    Returns a dict with optional keys: 'cert', 'key', 'chain'.
    """
    result: Dict[str, bytes] = {}
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        for name in zf.namelist():
            basename = name.rsplit('/', 1)[-1].lower()
            # Strip any trailing digits before the extension for matching
            # e.g. "fullchain72.pem" -> "fullchain", "privkey1.pem" -> "privkey"
            stem = basename.rsplit('.', 1)[0]  # remove extension

            if stem.startswith(('privkey', 'key', 'certificate_key')):
                result['key'] = zf.read(name)
            elif stem.startswith('cert'):
                result['cert'] = zf.read(name)
            elif stem.startswith('chain') or stem.startswith('intermediate'):
                result['chain'] = zf.read(name)
            elif stem.startswith('fullchain'):
                # Use fullchain as the cert (contains cert + chain concatenated)
                result.setdefault('cert', zf.read(name))
    return result


# ── Proxy-host payload builder ──

def minimal_host_payload(host: Dict[str, Any]) -> Dict[str, Any]:
    # Keep only fields that the API expects for proxy-hosts.
    payload = {}
    payload['domain_names'] = host.get('domain_names') or host.get('domains') or []
    payload['forward_scheme'] = host.get('forward_scheme', host.get('scheme','http'))
    payload['forward_host'] = host.get('forward_host') or host.get('forwarding_host') or host.get('forwardTo') or ''
    payload['forward_port'] = host.get('forward_port') or host.get('forwarding_port') or host.get('forwardToPort') or 80

    # In NPM standard, access_list_id is 0 for public. In NPMPlus, access_list_id is rejected
    # by the JSON schema if present. So only set it if greater than 0.
    access_list_id = int(host.get('access_list_id') or 0)
    if access_list_id > 0:
        payload['access_list_id'] = access_list_id

    payload['certificate_id'] = int(host.get('certificate_id') or 0)
    payload['ssl_forced'] = bool(host.get('ssl_forced', False))
    payload['caching_enabled'] = bool(host.get('caching_enabled', False))
    payload['block_exploits'] = bool(host.get('block_exploits', False))
    payload['advanced_config'] = host.get('advanced_config') or ''
    payload['meta'] = host.get('meta', { 'letsencrypt_agree': False })
    payload['allow_websocket_upgrade'] = bool(host.get('allow_websocket_upgrade', True))
    payload['http2_support'] = bool(host.get('http2_support', True))
    payload['enabled'] = bool(host.get('enabled', True))
    payload['locations'] = host.get('locations', [])
    payload['hsts_enabled'] = bool(host.get('hsts_enabled', False))
    payload['hsts_subdomains'] = bool(host.get('hsts_subdomains', False))

    # Preserve NPMPlus-specific options if present
    for k, v in host.items():
        if k.startswith('npmplus_') and k not in payload:
            payload[k] = v

    return payload


# ── Certificate sync ──

def challenge_settings(cert):
    meta = cert.get('meta') or {}
    plus_provider = cert.get('npmplus_dns_provider')
    settings = {'dns_challenge': bool(plus_provider or meta.get('dns_challenge'))}
    if settings['dns_challenge']:
        settings['dns_provider'] = plus_provider or meta.get('dns_provider')
        for key in ('propagation_seconds', 'dns_provider_credentials'):
            value = cert.get(f'npmplus_{key}') if plus_provider else meta.get(key)
            if value is not None:
                settings[key] = value
        settings.setdefault('propagation_seconds', 0)
    if meta.get('key_type') is not None:
        settings['key_type'] = meta['key_type']
    if cert.get('npmplus_reuse_key') is not None:
        settings['reuse_key'] = cert['npmplus_reuse_key']
    elif meta.get('reuse_key') is not None:
        settings['reuse_key'] = meta['reuse_key']
    return settings


def certificate_domains(cert):
    return tuple(sorted({domain.lower() for domain in cert.get('domain_names') or []}))


def matches_certificate(source, destination):
    domains = certificate_domains(destination)
    return domains == certificate_domains(source) or (
        (source.get('provider') or 'other') == 'other'
        and (destination.get('provider') or 'other') == 'other'
        and bool(source.get('nice_name'))
        and destination.get('nice_name') == source['nice_name']
        and set(domains).issubset(certificate_domains(source))
    )


def sync_certificates(src_client, dst_client, mirror=True, dry_run=False,
                      exclude_domains=None, src_certs=None, certificate_api='npm',
                      dns_credentials=None, counts=None):
    """Reconcile certificates and return a destination-specific ID mapping."""
    if certificate_api not in ('npm', 'npmplus'):
        raise ValueError('certificate_api must be npm or npmplus')
    if src_certs is None:
        src_certs = src_client.get_certificates()
    dst_certs = dst_client.get_certificates()
    excludes = exclude_domains or []
    counts = Counter() if counts is None else counts
    id_map = {}

    for cert in src_certs:
        domains = certificate_domains(cert)
        if not domains or should_exclude(domains, excludes):
            counts['skipped'] += 1
            continue
        nice_name = cert.get('nice_name') or ','.join(domains)
        provider = cert.get('provider') or 'other'
        candidates = [
            dst for dst in dst_certs
            if (dst.get('provider') or 'other') == provider
            and not should_exclude(certificate_domains(dst), excludes)
            and matches_certificate(cert, dst)
        ]
        if provider == 'letsencrypt':
            settings = challenge_settings(cert)
            method_keys = {'dns_challenge', 'dns_provider', 'propagation_seconds'}
            method_keys.add('reuse_key' if certificate_api == 'npmplus' else 'key_type')
            matching = None
            for candidate in candidates:
                existing_settings = challenge_settings(candidate)
                # NPMplus can omit the field when key reuse is disabled.
                existing_settings.setdefault('reuse_key', False)
                if all(existing_settings.get(key) == settings[key] for key in method_keys & settings.keys()):
                    matching = candidate
                    break
            if matching is None:
                action_added(f"Let's Encrypt certificate ({settings.get('dns_provider') or 'HTTP-01'}): {nice_name}")
                if dry_run:
                    counts['added'] += 1
                    continue
                if settings['dns_challenge']:
                    dns_provider = settings['dns_provider']
                    credentials = (dns_credentials or {}).get(dns_provider) or settings.get('dns_provider_credentials')
                    if not dns_provider or not credentials or not credentials.strip():
                        raise RuntimeError(f'Missing DNS provider or credentials for {nice_name}. Configure dns_credentials on the destination.')
                    settings['dns_provider_credentials'] = credentials
                matching = dst_client.create_letsencrypt_certificate(list(domains), settings, certificate_api)
                dst_certs.append(matching)
                counts['added'] += 1
            else:
                counts['unchanged'] += 1
            id_map[cert['id']] = matching['id']
        elif provider == 'other':
            matching = next(iter(candidates), None)
            change = None
            if matching is None:
                change = 'added'
                action_added(f'Certificate: {nice_name}')
            elif cert.get('expires_on') != matching.get('expires_on'):
                change = 'updated'
                action_updated(f'Certificate: {nice_name}')
            if not dry_run and change:
                files = extract_cert_files(src_client.download_certificate(cert['id']))
                if 'cert' not in files or 'key' not in files:
                    raise RuntimeError(f'Could not extract certificate and key for {nice_name}')
                created = matching is None
                if created:
                    matching = dst_client.create_custom_certificate(nice_name)
                try:
                    cert_pem, chain_pem = files['cert'], files.get('chain')
                    if certificate_api == 'npmplus' and chain_pem:
                        if chain_pem.strip() not in cert_pem:
                            cert_pem = cert_pem.rstrip() + b'\n' + chain_pem
                        chain_pem = None
                    dst_client.upload_certificate_files(
                        matching['id'], cert_pem, files['key'], chain_pem
                    )
                except Exception:
                    if created:
                        dst_client.delete_certificate(matching['id'])
                    raise
                if created:
                    matching.update(domain_names=list(domains), expires_on=cert.get('expires_on'))
                    dst_certs.append(matching)
            counts[change or 'unchanged'] += 1
            if matching is not None:
                id_map[cert['id']] = matching['id']
        else:
            counts['skipped'] += 1
            warn(f'Skipping unsupported certificate provider {provider} for {nice_name}')

    if mirror:
        prune_certificates(dst_client, src_certs, excludes, dry_run, counts=counts)
    return id_map


def prune_certificates(dst_client, src_certs, exclude_domains, dry_run=False, counts=None):
    """Remove unmatched certificates after proxy hosts have been reconciled."""
    in_use = {
        int(host.get(field) or 0)
        for host in dst_client.get_proxy_hosts()
        for field in ('certificate_id', 'npmplus_mtls_certificate_id')
    }
    for cert in dst_client.get_certificates():
        if cert.get('provider') not in (None, 'other', 'letsencrypt'):
            continue
        domains = certificate_domains(cert)
        if not domains or cert['id'] in in_use or should_exclude(domains, exclude_domains):
            continue
        if any(matches_certificate(source, cert) for source in src_certs):
            continue
        action_deleted(f"Certificate: {cert.get('nice_name') or ','.join(domains)}")
        if not dry_run:
            dst_client.delete_certificate(cert['id'])
        if counts is not None:
            counts['deleted'] += 1


# ── Proxy-host sync ──

def sync_proxy_hosts(src_client, dst_client,
                     mirror: bool = True, dry_run: bool = False,
                     exclude_domains: Optional[List[str]] = None,
                     cert_id_map: Optional[Dict[int, int]] = None,
                     src_hosts: Optional[List[Dict[str, Any]]] = None, counts=None):
    counts = Counter() if counts is None else counts
    if src_hosts is None:
        info('Fetching source proxy hosts...')
        src_hosts = src_client.get_proxy_hosts()
    info(f'Found {len(src_hosts)} host(s) in source')

    info('Fetching destination proxy hosts...')
    dst_hosts = dst_client.get_proxy_hosts()
    info(f'Found {len(dst_hosts)} host(s) in destination')

    # Map destinations by canonical domain (sorted tuple of domain names)
    dst_map = {}
    for h in dst_hosts:
        names = h.get('domain_names') or []
        key = tuple(sorted(names))
        dst_map[key] = h

    src_keys = set()
    # Create or update
    for host in src_hosts:
        names = host.get('domain_names') or []

        # Apply exclusion filter
        if exclude_domains and should_exclude(names, exclude_domains):
            counts['skipped'] += 1
            info(f'Excluding: {",".join(names)}')
            continue

        key = tuple(sorted(names))
        src_keys.add(key)
        dst_existing = dst_map.get(key)
        payload = minimal_host_payload(host)

        # Translate certificate_id using the mapping from cert sync
        destination_cert_id = int((dst_existing or {}).get('certificate_id') or 0)
        if cert_id_map is None:
            payload['certificate_id'] = destination_cert_id
        elif payload['certificate_id']:
            payload['certificate_id'] = cert_id_map.get(payload['certificate_id'], destination_cert_id)

        if dst_existing is None:
            action_added(' '.join(names))
            if not dry_run:
                for attempt in range(3):
                    try:
                        dst_client.create_proxy_host(payload)
                        break
                    except Exception as e:
                        if attempt < 2 and ('502' in str(e) or '504' in str(e) or 'timeout' in str(e).lower()):
                            time.sleep(1.5)
                            continue
                        raise
                time.sleep(0.3)
            counts['added'] += 1
        else:
            # Compare relevant fields; if different, update
            # Use minimal payload for comparison
            dst_min = minimal_host_payload(dst_existing)
            if dst_min != payload:
                action_updated(' '.join(names))
                if not dry_run:
                    for attempt in range(3):
                        try:
                            dst_client.update_proxy_host(dst_existing.get('id'), payload)
                            break
                        except Exception as e:
                            if attempt < 2 and ('502' in str(e) or '504' in str(e) or 'timeout' in str(e).lower()):
                                time.sleep(1.5)
                                continue
                            raise
                    time.sleep(0.3)
                counts['updated'] += 1
            else:
                counts['unchanged'] += 1
                debug('Unchanged: ' + ','.join(names))

    # Mirror: delete hosts in dst that are not in src
    if mirror:
        for key, h in dst_map.items():
            if key not in src_keys:
                names = h.get('domain_names') or []
                if exclude_domains and should_exclude(names, exclude_domains):
                    info(f"Preserving excluded host on destination: {','.join(names)}")
                    continue
                action_deleted(','.join(names))
                if not dry_run:
                    dst_client.delete_proxy_host(h.get('id'))
                counts['deleted'] += 1
