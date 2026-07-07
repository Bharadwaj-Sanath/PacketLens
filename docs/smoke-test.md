# Production-style smoke test

Use only the repository's synthetic demo capture against public services.

## Local preview

Start the API from the repository root:

```powershell
$env:PACKETLENS_CORS_ORIGINS = "http://127.0.0.1:4173"
& ".\backend\.venv\Scripts\python.exe" -m uvicorn backend.app.api.main:app `
    --host 127.0.0.1 --port 8000 --workers 1
```

Build and preview the frontend in another terminal:

```powershell
Set-Location frontend
$env:VITE_API_URL = "http://127.0.0.1:8000"
npm ci
npm run build
npm run preview -- --host 127.0.0.1 --port 4173
```

Run the smoke test from the repository root:

```powershell
& ".\backend\.venv\Scripts\python.exe" .\scripts\release_smoke.py
```

It verifies:

- API version, health, security headers, CORS, and gzip;
- the 48-frame deterministic demo upload;
- endpoint, flow, story, timeline, reconstruction, event, and packet endpoints;
- expected DNS, HTTP, ICMP, SIP/DTMF, TCP close, and TCP reset events;
- unknown capture handling and controlled upload errors;
- direct SPA requests for Overview, Endpoints, Flows, Timeline, Replay, Story,
  and Report;
- the complete bundled demo response;
- backend processing timings and end-to-end wall time.

## Hosted verification

```powershell
& ".\backend\.venv\Scripts\python.exe" .\scripts\release_smoke.py `
    --api-url https://packetlens-api.onrender.com `
    --web-url https://packetlens-web.onrender.com `
    --timeout 120
```

A passing run ends with:

```text
PacketLens v0.2.0 release smoke test passed.
```
