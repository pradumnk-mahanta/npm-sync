import time, os, sys, signal
import yaml
from api import NPMClient
from sync import (
    sync_proxy_hosts,
    sync_certificates,
    prune_certificates,
    get_certificates_fingerprint,
    get_hosts_fingerprint,
)
from utils import info, warn, error, set_log_level

shutdown = False
def handle_sig(signum, frame):
    global shutdown
    info('Shutdown signal received, exiting...')
    shutdown = True

signal.signal(signal.SIGINT, handle_sig)
signal.signal(signal.SIGTERM, handle_sig)

def load_config(path='config.yml'):
    cfg_path = os.environ.get('NPM_SYNC_CONFIG', path)
    if not os.path.exists(cfg_path):
        print('Config file not found at %s' % cfg_path)
        sys.exit(1)
    with open(cfg_path, 'r') as f:
        return yaml.safe_load(f)

def main():
    cfg = load_config()
    log_level = cfg.get('log_level', os.environ.get('LOG_LEVEL', 'info'))
    set_log_level(log_level)

    interval_hours = cfg.get('interval_hours', cfg.get('interval', 12))
    interval = int(interval_hours) * 3600
    dry_run = cfg.get('dry_run', False)

    source = cfg.get('source') or cfg.get('src') or cfg.get('origin')
    destinations = cfg.get('destinations') or cfg.get('targets') or cfg.get('destination') or []
    if not source or not destinations:
        print('Source and at least one destination must be defined in config.yml')
        sys.exit(1)

    # Support list of destinations
    if isinstance(destinations, dict):
        destinations = [destinations]

    defaults = dict(mirror=True, exclude_domains=[], sync_certificates=False, force_sync=False)
    destinations = [
        {**defaults, **{key: cfg[key] for key in defaults if key in cfg}, **dst}
        for dst in destinations
    ]
    info(f'Starting npm-sync (interval_hours={interval_hours}, dry_run={dry_run}, log_level={log_level})')
    last_fingerprints = {}

    while not shutdown:
        try:
            src_client = NPMClient(
                source['host'], source['username'], source['password'],
                tls_verify=source.get('tls_verify', True),
            )
        except Exception as e:
            error(f'Failed to log in to source: {e}')
            if not shutdown:
                time.sleep(60)
            continue

        try:
            src_hosts = src_client.get_proxy_hosts()
        except Exception as e:
            error(f'Failed to fetch source proxy hosts: {e}')
            if not shutdown:
                time.sleep(60)
            continue

        src_certs = None
        if any(dst['sync_certificates'] for dst in destinations):
            try:
                src_certs = src_client.get_certificates()
            except Exception as e:
                warn(f'Failed to fetch source certificates: {e}')

        for index, dst in enumerate(destinations):
            try:
                excludes = dst['exclude_domains'] or []
                sync_certs = dst['sync_certificates']
                if sync_certs and src_certs is None:
                    continue
                fingerprint = (
                    get_hosts_fingerprint(src_hosts, excludes),
                    get_certificates_fingerprint(src_certs, excludes) if sync_certs else None,
                )
                if not dst['force_sync'] and last_fingerprints.get(index) == fingerprint:
                    info(f"Origin unchanged for {dst['host']}. Skipping sync.")
                    continue

                try:
                    dst_client = NPMClient(
                        dst['host'], dst['username'], dst['password'],
                        tls_verify=dst.get('tls_verify', True),
                    )
                except Exception as e:
                    warn(f"Failed to log in to destination {dst['host']}: {e}")
                    continue
                cert_id_map = None
                if sync_certs:
                    cert_id_map = sync_certificates(
                        src_client, dst_client, mirror=False, dry_run=dry_run,
                        exclude_domains=excludes, src_certs=src_certs,
                        certificate_api=dst.get('certificate_api', 'npm'),
                        dns_credentials=dst.get('dns_credentials'),
                    )
                sync_proxy_hosts(
                    src_client, dst_client, mirror=dst['mirror'], dry_run=dry_run,
                    exclude_domains=excludes, cert_id_map=cert_id_map, src_hosts=src_hosts,
                )
                if sync_certs and dst['mirror']:
                    prune_certificates(dst_client, src_certs, excludes, dry_run)
                if not dry_run:
                    last_fingerprints[index] = fingerprint
            except Exception as e:
                warn(f"Sync error for {dst['host']}: {e}")

        # Sleep until next run OR break if shutdown requested
        for _ in range(int(interval/5)):
            if shutdown:
                break
            time.sleep(5)

    info('npm-sync exiting.')
if __name__ == '__main__':
    main()
