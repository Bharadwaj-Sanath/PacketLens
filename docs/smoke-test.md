# Production-style smoke test

This check exercises a running PacketLens API and production frontend preview
using only `sample_pcaps/test.pcap`.

## 1. Start the API

From the repository root in an environment with
`backend/requirements-dev.txt` installed:

```powershell
$env:PACKETLENS_CORS_ORIGINS = "http://127.0.0.1:4173"

python -m uvicorn backend.app.api.main:app `
    --host 127.0.0.1 `
    --port 8000 `
    --workers 1
```

Keep this terminal open.

## 2. Build and preview the frontend

In another terminal:

```powershell
Push-Location frontend

$env:VITE_API_URL = "http://127.0.0.1:8000"
npm ci
npm run build
npm run preview -- --host 127.0.0.1 --port 4173

Pop-Location
```

Keep this terminal open.

## 3. Run the release smoke test

In a third terminal from the repository root:

```powershell
& .\backend\.venv\Scripts\python.exe .\scripts\release_smoke.py
```

The script verifies:

- API health and baseline response headers;
- the configured CORS origin;
- gzip compression;
- upload and analysis of the deterministic synthetic PCAP;
- all capture-specific result endpoints;
- unknown capture handling;
- controlled unsupported-extension and malformed-capture errors;
- direct requests to every frontend SPA route;
- availability of the built-in sample response.

A passing run ends with:

```text
PacketLens release smoke test passed.
```

## Hosted verification

After deployment, point the same script at the public services:

```powershell
& .\backend\.venv\Scripts\python.exe .\scripts\release_smoke.py `
    --api-url https://<api-host> `
    --web-url https://<frontend-host>
```

Use only the repository's synthetic fixture against a public deployment.
