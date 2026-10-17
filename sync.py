import fnmatch
import hashlib
import io
import time
import zipfile
from typing import List, Dict, Any, Optional
from utils import info, action_added, action_updated, action_deleted, warn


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

    Captures certificate ID, domain names, expires_on, modified_on, and nice_name.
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

            if stem.startswith('cert') or stem.startswith('certificate'):
                # standalone cert (cert.pem, cert1.pem, certificate.pem)
                # but NOT certificate_key
                if not stem.startswith('certificate_key'):
                    result['cert'] = zf.read(name)
            elif stem.startswith('privkey') or stem.startswith('key') or stem.startswith('certificate_key'):
                result['key'] = zf.read(name)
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

def sync_certificates(src_client, dst_client,
                      mirror: bool = True, dry_run: bool = False,
                      exclude_domains: Optional[List[str]] = None,
                      src_certs: Optional[List[Dict[str, Any]]] = None) -> Dict[int, int]:
    """Sync SSL certificates from source → destination.

    Certificates are matched by their sorted domain-name set.
    New certs are downloaded from the source (ZIP) and uploaded to the
    destination as custom ("other") certificates.
    If a certificate exists on destination but has renewed on source
    (different expires_on), the new files are uploaded to update it.

    Returns a mapping  {source_cert_id: destination_cert_id}  so that
    proxy-host sync can translate certificate references.
    """
    if src_certs is None:
        info('Fetching source certificates...')
        src_certs = src_client.get_certificates()
    info(f'Found {len(src_certs)} certificate(s) in source')

    info('Fetching destination certificates...')
    dst_certs = dst_client.get_certificates()
    info(f'Found {len(dst_certs)} certificate(s) in destination')

    # Map destination certs by canonical domain key
    dst_cert_map: Dict[tuple, Dict] = {}
    for c in dst_certs:
        domains = c.get('domain_names') or []
        key = tuple(sorted(d.lower() for d in domains))
        if key:
            dst_cert_map[key] = c

    id_map: Dict[int, int] = {}
    src_keys: set = set()

    for cert in src_certs:
        domains = cert.get('domain_names') or []
        nice_name = cert.get('nice_name') or ','.join(domains)

        # Skip certs with no domains (e.g. expired placeholders)
        key = tuple(sorted(d.lower() for d in domains))
        if not key:
            info(f'Skipping certificate with no domains: {nice_name}')
            continue

        # Apply exclusion filter
        if exclude_domains and should_exclude(domains, exclude_domains):
            info(f'Excluding certificate: {nice_name}')
            continue

        src_keys.add(key)
        dst_cert = dst_cert_map.get(key)

        if dst_cert is None:
            # ── Create new certificate on destination ──
            action_added(f'Certificate: {nice_name}')
            if not dry_run:
                try:
                    zip_bytes = src_client.download_certificate(cert['id'])
                    files = extract_cert_files(zip_bytes)
                    if 'cert' not in files or 'key' not in files:
                        warn(f'Could not extract cert/key for "{nice_name}", skipping')
                        continue

                    new_cert = dst_client.create_custom_certificate(nice_name)
                    new_id = new_cert.get('id') if isinstance(new_cert, dict) else None
                    if not new_id:
                        warn(f'Failed to create certificate record for "{nice_name}"')
                        continue

                    dst_client.upload_certificate_files(
                        new_id, files['cert'], files['key'], files.get('chain')
                    )
                    id_map[cert['id']] = new_id
                except Exception as e:
                    warn(f'Failed to sync certificate "{nice_name}": {e}')
        else:
            # ── Certificate already exists on destination ──
            id_map[cert['id']] = dst_cert['id']
            src_expiry = cert.get('expires_on')
            dst_expiry = dst_cert.get('expires_on')

            # Check if source certificate was renewed or updated
            if src_expiry and dst_expiry and src_expiry != dst_expiry:
                action_updated(f'Certificate (renewed): {nice_name} [{dst_expiry} -> {src_expiry}]')
                if not dry_run:
                    try:
                        zip_bytes = src_client.download_certificate(cert['id'])
                        files = extract_cert_files(zip_bytes)
                        if 'cert' in files and 'key' in files:
                            dst_client.upload_certificate_files(
                                dst_cert['id'], files['cert'], files['key'], files.get('chain')
                            )
                        else:
                            warn(f'Could not extract cert/key for renewal of "{nice_name}"')
                    except Exception as e:
                        warn(f'Failed to update certificate files for "{nice_name}": {e}')
            else:
                info(f'Certificate up-to-date: {nice_name}')

    # Mirror: remove destination certs that don't exist on source
    if mirror:
        for key, c in dst_cert_map.items():
            if key not in src_keys:
                nice_name = c.get('nice_name') or ','.join(c.get('domain_names', []))
                action_deleted(f'Certificate: {nice_name}')
                if not dry_run:
                    try:
                        dst_client.delete_certificate(c['id'])
                    except Exception as e:
                        warn(f'Failed to delete certificate {c.get("id")}: {e}')

    return id_map


# ── Proxy-host sync ──

def sync_proxy_hosts(src_client, dst_client,
                     mirror: bool = True, dry_run: bool = False,
                     exclude_domains: Optional[List[str]] = None,
                     cert_id_map: Optional[Dict[int, int]] = None,
                     src_hosts: Optional[List[Dict[str, Any]]] = None):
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
            info(f'Excluding: {",".join(names)}')
            continue

        key = tuple(sorted(names))
        src_keys.add(key)
        dst_existing = dst_map.get(key)
        payload = minimal_host_payload(host)

        # Translate certificate_id using the mapping from cert sync
        if cert_id_map is not None:
            src_cert_id = int(host.get('certificate_id') or 0)
            if src_cert_id > 0:
                payload['certificate_id'] = cert_id_map.get(src_cert_id, 0)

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
                        warn(f"Failed to create {' '.join(names)}: {e}")
                time.sleep(0.3)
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
                            warn(f"Failed to update {' '.join(names)}: {e}")
                    time.sleep(0.3)
            else:
                info('Unchanged: ' + ','.join(names))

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
                    try:
                        dst_client.delete_proxy_host(h.get('id'))
                    except Exception as e:
                        warn(f'Failed to delete {h.get("id")}: {e}')
