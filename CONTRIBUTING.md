# Contributing to PacketLens

## Development setup

Follow the local setup in the root [README](README.md). Install backend
development dependencies from `backend/requirements-dev.txt` and frontend
dependencies with `npm ci`.

## Before opening a pull request

Run from the repository root:

```bash
python -m compileall -q backend scripts
python -m pytest backend/tests -q
python scripts/e3_typography_audit.py
python scripts/e3_usability_audit.py
python scripts/e4_playback_audit.py
python scripts/e5_release_audit.py
cd frontend
npm run lint
npm run build
```

A change is ready for review only when all checks pass.

## Capture safety rules

- Do not commit real packet captures.
- Use `sample_pcaps/packetlens-demo.pcap` or generate a synthetic fixture.
- Use documentation-only IP ranges for public examples.
- Do not include hostnames, cookies, credentials, tokens, MAC addresses from
  real equipment, or other identifying metadata.
- Keep new fixtures small, deterministic, and explained by tests.

The repository ignores `.pcap` and `.pcapng` files globally except for the
approved public sample.

## Engineering expectations

- Add regression tests for parser, API, analysis, or security behavior changes.
- Preserve deterministic ordering where user-visible lists can tie.
- Keep user-facing claims evidence-based. Port association is not proof of
  application semantics, encryption, compromise, or intent.
- Do not add a second backend worker without replacing the process-local capture
  store with shared storage.
- Document new environment variables and operational limits.
- Avoid broad refactors in the same commit as a focused bug fix.

## Commit style

Use concise imperative commits, for example:

```text
fix: reject mismatched capture headers
feat: add temporary capture isolation
perf: split frontend route bundles
```
