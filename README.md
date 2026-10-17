# npm-sync

`npm-sync` synchronizes **Proxy Hosts** from a source Nginx Proxy Manager (NPM) to one or more destination instances in **mirror mode**. It runs inside a Docker container and can be scheduled to run periodically (default: every 12 hours).

Features
- Unidirectional mirror from source → destination(s) for **Proxy Hosts**.
- **SSL Certificate sync** – downloads certs from source and uploads to destinations; certificate IDs are automatically mapped for proxy hosts.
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

### Excluding domains

Add an `exclude_domains` list to `config.yml`. Patterns use shell-style wildcards (`*` matches everything, `?` matches one character). If **any** domain name on a proxy host matches **any** pattern, the entire host is skipped.

```yaml
exclude_domains:
  - "internal.example.com"        # exact domain
  - "*.local.lan"                 # all subdomains of local.lan
  - "staging-*"                   # any domain starting with staging-
```

Exclusions also apply to certificate sync – certificates whose domain names match an excluded pattern will not be synced.

### Syncing certificates

Set `sync_certificates: true` in `config.yml`. Certificates are matched between source and destination by their domain names. New certificates are downloaded from the source (as a ZIP of PEM files) and re-uploaded to the destination as custom certificates. When proxy hosts are synced, their `certificate_id` is automatically translated to the corresponding destination certificate ID.

```yaml
sync_certificates: true
```

### Smart change detection

`npm-sync` tracks SHA-256 fingerprints of certificates and proxy hosts on the origin. During periodic runs:
- If nothing on the origin has changed, the destination sync cycle is skipped completely.
- If origin certificates change (e.g. Let's Encrypt renewal), certificates are downloaded and updated on the destinations.
- To bypass fingerprint caching and force a sync on every cycle, add `force_sync: true` to `config.yml`.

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

