# PacketLens deployment

PacketLens is configured as a two-service Render Blueprint:

- `packetlens-web`: a static Vite site
- `packetlens-api`: a single-worker FastAPI web service

Current public deployment:

- Frontend: `https://packetlens-web.onrender.com`
- API: `https://packetlens-api.onrender.com`

The Blueprint wires the frontend and backend hostnames into each other, applies
frontend security headers, enables SPA rewrites, and configures `/healthz` as
the backend health check.

## Deploy from GitHub

1. Push the sanitized repository to GitHub.
2. In Render, create a **Blueprint** and select the repository.
3. Review the two services detected from `render.yaml`.
4. Deploy the Blueprint.
5. Open the frontend URL and upload `sample_pcaps/test.pcap`.
6. Verify the backend directly at `https://<api-host>/healthz`.

The service names in `render.yaml` may be changed before the first deploy when
those names are already used in the Render workspace. Keep the `fromService`
references synchronized with any name changes.

## Why the backend uses one worker

Capture results are intentionally temporary and stored in process memory. The
backend start command therefore uses `--workers 1`. Multiple workers would each
hold a different capture store, causing follow-up requests to intermittently
return `404` for valid capture IDs.

## Free-service behavior

Render free web services can sleep when idle and use an ephemeral filesystem.
PacketLens does not depend on persistent local files: raw uploads are deleted
after analysis and result data is intentionally temporary. A backend restart or
sleep cycle invalidates old capture IDs, and the frontend asks the user to
upload the capture again.

For current free-tier limits and cold-start behavior, check Render's official
free-instance documentation before deployment.

## Environment variables

| Variable | Default | Purpose |
| --- | ---: | --- |
| `PACKETLENS_CORS_ORIGINS` | local Vite origins | Comma-separated HTTP(S) frontend origins. Host-only Render values are normalized to HTTPS. |
| `PACKETLENS_MAX_UPLOAD_MB` | `50` | Maximum uploaded capture size. |
| `PACKETLENS_MAX_CAPTURE_FRAMES` | `25000` | Maximum frames read from one capture. |
| `PACKETLENS_MAX_PARSE_SECONDS` | `15` | Parsing deadline in seconds. |
| `PACKETLENS_MAX_CONCURRENT_ANALYSES` | `1` | Simultaneous capture analyses. |
| `PACKETLENS_CAPTURE_TTL_SECONDS` | `1800` | In-memory result lifetime. |
| `PACKETLENS_MAX_STORED_CAPTURES` | `5` | Maximum temporary result sets. |
| `VITE_API_URL` | local API URL | Explicit frontend API base URL. |
| `VITE_API_HOST` | unset locally | Host-only API value supplied by Render. |

## Local production-style check

Run the backend from the repository root:

```bash
python -m uvicorn backend.app.api.main:app --host 127.0.0.1 --port 8000
```

Build and preview the frontend:

```bash
cd frontend
npm ci
npm run build
npm run preview -- --host 127.0.0.1 --port 4173
```

Then run the [production-style smoke test](smoke-test.md) from the repository
root.
