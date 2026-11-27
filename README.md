# npm-sync

`npm-sync` synchronizes **Proxy Hosts** from a source Nginx Proxy Manager (NPM) to one or more destination instances in **mirror mode**. It runs inside a Docker container and can be scheduled to run periodically (default: every 12 hours).

Features
- Unidirectional mirror from source → destination(s) for **Proxy Hosts**.
- **SSL Certificate sync** – issues renewable Let's Encrypt certificates on destinations, transfers custom PEM files, and maps certificate IDs for proxy hosts.
- **Domain exclusion** – skip specific domains (or wildcard patterns) during sync.
- Create, update and delete entries on destination so it matches the source (mirror mode).
- Multi-target support (one or more destinations).
- Runs periodically (configurable interval).
- Colored logs (added / updated / deleted).
- Simple configuration via `config.yml`.

## Quick start

1. Copy `config.example.yml` to `config.yml` and edit the host and credentials.
2. Build the image:
```bash
docker build -t ghcr.io/jeffersonraimon/npm-sync:latest .
```
3. Run (bind your config):
```bash
docker run -d -v $(pwd)/config.yml:/app/config.yml --name npm-sync ghcr.io/jeffersonraimon/npm-sync:latest
```

Or use the provided image name in GHCR once published: `ghcr.io/jeffersonraimon/npm-sync`.

## Configuration

### HTTPS and private certificates

Set `tls_verify` under `source` or an individual destination. Verification defaults to `true`. For a private CA or a self-signed certificate, mount the trusted PEM file into the container and set `tls_verify: /certs/npm-ca.pem`. Use the hostname or IP address listed in the certificate. Setting `tls_verify: false` disables certificate and hostname verification for that instance.

### Destination settings

Each destination can set `exclude_domains`, `sync_certificates`, `force_sync`, and `mirror`. Existing top-level settings serve as defaults for destinations that omit them. A destination's `exclude_domains` replaces the default list. Set it to `[]` to clear inherited exclusions.

```yaml
destinations:
  - host: "https://npm-dest.example.com"
    username: "admin@example.com"
    password: "changeme"
    mirror: false
    force_sync: true
    sync_certificates: true
    exclude_domains:
      - "*.internal.example.com"
    certificate_api: npm
    dns_credentials:
      cloudflare: |
        dns_cloudflare_api_token = YOUR_TOKEN
```

- `exclude_domains` accepts case-insensitive shell-style patterns. If any domain on a host or certificate matches, sync skips that entire entry and mirror preserves it.
- `sync_certificates` enables certificate reconciliation and maps source certificate IDs to destination IDs. When disabled, existing hosts keep their destination certificate and new hosts start without an assigned certificate.
- `force_sync` reconciles the destination on every cycle, even when the relevant source configuration is unchanged. The default is `false`.
- `mirror` removes destination-only proxy hosts and, when certificate sync is enabled, unmatched certificates that are no longer used by proxy hosts. Set `mirror: false` to keep destination-only entries. The default is `true`.

### Renewable certificates

With `sync_certificates: true`, the destination issues its own Let's Encrypt certificate using the source domains and challenge method, including the DNS provider and propagation delay for DNS-01. The destination manages subsequent renewals. Set `certificate_api: npmplus` for an NPMplus destination. The default `npm` uses the standard NPM API.

DNS-01 issuance needs provider credentials. Set `dns_credentials` on each destination when the source API omits the credentials, or to use a different token on that destination. The entry key is the source DNS provider name, such as `cloudflare`. HTTP-01 issuance requires the ACME validation request to reach the destination. [NPM certificate implementation](https://github.com/NginxProxyManager/nginx-proxy-manager/blob/develop/backend/internal/certificate.js) · [NPMplus certificate implementation](https://github.com/ZoeyVid/NPMplus/blob/develop/backend/internal/certificate.js)

Custom certificates still use PEM transfer. If a previous sync imported a Let's Encrypt certificate as a custom certificate, the next sync issues a managed certificate and switches synced proxy hosts to it. The old custom certificate can remain alongside the managed certificate.

### Change detection

Each destination tracks fingerprints of the source entries it syncs. Changes affecting one destination's scope leave the others on their own schedules. Failed destinations retry on the next cycle.

## Testing

A test suite is included in `tests/`:

```bash
# Run unit tests (fast, no server connection required)
python run_tests.py

# Run all unit tests plus live integration tests against config.yml
python run_tests.py --live
```

## Files
- `main.py` — entrypoint, periodic loop, and origin change detection
- `api.py` — NPM / NPMPlus API client
- `sync.py` — synchronization logic, payload adaptation, fingerprinting
- `utils.py` — helpers and colored logging
- `tests/` — persistent automated test suite
  - `test_exclusion.py` — unit tests for wildcard/exact domain filtering
  - `test_payload.py` — unit tests for proxy host payload building & NPMPlus compatibility
  - `test_certificates.py` — unit tests for ZIP extraction, renewals, fingerprinting
  - `test_live.py` — live integration tests against configured servers
- `run_tests.py` — test runner CLI (`--live` support)
- `config.example.yml` — example configuration
- `docker-compose.example.yml` — docker compose example configuration
- `Dockerfile`, `requirements.txt`, `LICENSE`

