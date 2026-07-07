# PacketLens deployment

PacketLens uses a two-service Render Blueprint:

- `packetlens-web`: static Vite frontend
- `packetlens-api`: one-worker FastAPI service

Deployment targets:

- Frontend: `https://packetlens-web.onrender.com`
- API: `https://packetlens-api.onrender.com`

## Blueprint deployment

1. Push the verified repository to GitHub.
2. In Render, create or update the Blueprint from `render.yaml`.
3. Confirm the API uses the start command:

   ```text
   uvicorn backend.app.api.main:app --host 0.0.0.0 --port $PORT --workers 1
   ```

4. Confirm the static service publishes `frontend/dist` and rewrites all routes
   to `/index.html`.
5. Deploy both services.
6. Verify `/healthz`, load the built-in demo, upload
   `sample_pcaps/packetlens-demo.pcap`, and run `scripts/release_smoke.py`.

## Why one API worker

Capture results are stored in process memory. Multiple workers would not share
capture IDs, so follow-up endpoint requests could reach the wrong worker.

## Environment variables

| Variable | Default | Purpose |
| --- | ---: | --- |
| `PACKETLENS_CORS_ORIGINS` | local Vite origins | Comma-separated allowed frontend origins. |
| `PACKETLENS_MAX_UPLOAD_MB` | `50` | Maximum capture file size. |
| `PACKETLENS_MAX_CAPTURE_FRAMES` | `25000` | Maximum frames processed. |
| `PACKETLENS_MAX_PARSE_SECONDS` | `15` | Parsing deadline. |
| `PACKETLENS_MAX_CONCURRENT_ANALYSES` | `1` | Simultaneous analyses. |
| `PACKETLENS_CAPTURE_TTL_SECONDS` | `1800` | Result lifetime. |
| `PACKETLENS_MAX_STORED_CAPTURES` | `5` | Maximum stored result sets. |
| `VITE_API_URL` | local API URL | Explicit frontend API base URL. |
| `VITE_API_HOST` | unset locally | Host supplied by Render Blueprint. |

## Local production preview

Terminal 1, repository root:

```powershell
$env:PACKETLENS_CORS_ORIGINS = "http://127.0.0.1:4173"
& ".\backend\.venv\Scripts\python.exe" -m uvicorn backend.app.api.main:app `
    --host 127.0.0.1 --port 8000 --workers 1
```

Terminal 2:

```powershell
Set-Location frontend
$env:VITE_API_URL = "http://127.0.0.1:8000"
npm ci
npm run build
npm run preview -- --host 127.0.0.1 --port 4173
```

Terminal 3:

```powershell
& ".\backend\.venv\Scripts\python.exe" .\scripts\release_smoke.py
```

The smoke test prints API parsing, analysis, processing, total, and client wall
clock timings. Hosted wall time can include network delay and a cold start; do
not compare it directly with local parser time.
