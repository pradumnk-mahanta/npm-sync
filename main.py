import time, os, sys, signal
import yaml
from api import NPMClient
from sync import (
    sync_proxy_hosts,
    sync_certificates,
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
    mirror = cfg.get('mirror', True)
    dry_run = cfg.get('dry_run', False)
    exclude_domains = cfg.get('exclude_domains', [])
    sync_certs = cfg.get('sync_certificates', False)
    force_sync = cfg.get('force_sync', False)

    source = cfg.get('source') or cfg.get('src') or cfg.get('origin')
    destinations = cfg.get('destinations') or cfg.get('targets') or cfg.get('destination') or []
    if not source or not destinations:
        print('Source and at least one destination must be defined in config.yml')
        sys.exit(1)

    # Support list of destinations
    if isinstance(destinations, dict):
        destinations = [destinations]

    info('Starting npm-sync (mirror=%s, interval_hours=%s, dry_run=%s, sync_certificates=%s, force_sync=%s, log_level=%s, excludes=%d pattern(s))' %
         (mirror, interval_hours, dry_run, sync_certs, force_sync, log_level, len(exclude_domains)))

    last_certs_fp = None
    last_hosts_fp = None
    cached_cert_id_map = {}

    while not shutdown:
        try:
            src_client = NPMClient(source['host'], source['username'], source['password'])
        except Exception as e:
            error('Failed to login to source: %s' % e)
            if shutdown: break
            time.sleep(60); continue

        # ── Check origin state for changes ──
        src_certs = None
        certs_fp = None
        certs_changed = False
        if sync_certs:
            try:
                src_certs = src_client.get_certificates()
                certs_fp = get_certificates_fingerprint(src_certs, exclude_domains)
                if last_certs_fp is None or certs_fp != last_certs_fp or force_sync:
                    certs_changed = True
            except Exception as e:
                warn('Failed to fetch source certificates: %s' % e)
                certs_changed = True

        src_hosts = None
        hosts_fp = None
        hosts_changed = False
        try:
            src_hosts = src_client.get_proxy_hosts()
            hosts_fp = get_hosts_fingerprint(src_hosts, exclude_domains)
            if last_hosts_fp is None or hosts_fp != last_hosts_fp or force_sync:
                hosts_changed = True
        except Exception as e:
            warn('Failed to fetch source proxy hosts: %s' % e)
            hosts_changed = True

        # Check if anything changed on origin
        is_initial_run = (last_hosts_fp is None and (not sync_certs or last_certs_fp is None))
        if not is_initial_run and not certs_changed and not hosts_changed:
            info('No changes detected on origin (certificates and proxy hosts unchanged). Skipping sync cycle.')
        else:
            if is_initial_run:
                info('Initial run: syncing origin to destination(s).')
            else:
                reasons = []
                if certs_changed:
                    reasons.append('certificates changed')
                if hosts_changed:
                    reasons.append('proxy hosts changed')
                info(f'Changes detected on origin ({", ".join(reasons)}). Starting sync.')

            all_destinations_ok = True
            # iterate destinations and sync each
            for dst in destinations:
                try:
                    dst_client = NPMClient(dst['host'], dst['username'], dst['password'])
                except Exception as e:
                    warn('Failed to login to destination %s: %s' % (dst.get('host'), e))
                    all_destinations_ok = False
                    continue

                # Sync certificates only if enabled AND (certs changed or initial run)
                if sync_certs:
                    if certs_changed or not cached_cert_id_map:
                        try:
                            cached_cert_id_map = sync_certificates(
                                src_client, dst_client,
                                mirror=mirror, dry_run=dry_run,
                                exclude_domains=exclude_domains,
                                src_certs=src_certs,
                            )
                        except Exception as e:
                            warn('Certificate sync error for %s: %s' % (dst.get('host'), e))
                            all_destinations_ok = False
                    else:
                        info('Origin certificates unchanged, skipping certificate sync for this destination.')

                # Sync proxy hosts if hosts changed, certs changed, or initial run
                try:
                    sync_proxy_hosts(
                        src_client, dst_client,
                        mirror=mirror, dry_run=dry_run,
                        exclude_domains=exclude_domains,
                        cert_id_map=cached_cert_id_map if sync_certs else None,
                        src_hosts=src_hosts,
                    )
                except Exception as e:
                    warn('Sync error for %s: %s' % (dst.get('host'), e))
                    all_destinations_ok = False

            # Update cached fingerprints only if all destinations synced without critical error
            if all_destinations_ok and not dry_run:
                if sync_certs and certs_fp is not None:
                    last_certs_fp = certs_fp
                if hosts_fp is not None:
                    last_hosts_fp = hosts_fp

        # Sleep until next run OR break if shutdown requested
        for _ in range(int(interval/5)):
            if shutdown:
                break
            time.sleep(5)

    info('npm-sync exiting.')
if __name__ == '__main__':
    main()
