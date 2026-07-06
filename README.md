# PacketLens

PacketLens turns packet-capture files into a readable investigation workspace.
Upload a `.pcap` or `.pcapng` capture and review capture statistics, devices,
conversations, a chronological timeline, a plain-language network story, and a
printable report.

The project is built as a security-analysis portfolio project: the backend does
bounded, incremental parsing; the API isolates each upload with a random
capture ID; and the frontend presents evidence without claiming more than the
capture can prove.

> **Privacy warning:** packet captures can contain credentials, identifiers,
> internal addresses, hostnames, and application data. Use the synthetic sample
> for demonstrations. Do not upload sensitive captures to a public deployment.

## Live demo

- **Application:** https://packetlens-web.onrender.com
- **API status:** https://packetlens-api.onrender.com
- **Interactive API docs:** https://packetlens-api.onrender.com/docs

The frontend is served as a static site. The free API service can take about a
minute to wake after an idle period, so the first upload may be slower than
subsequent requests. The built-in synthetic sample does not require an API
upload.

## Highlights

- Accepts classic PCAP and PCAPNG files.
- Parses captures incrementally with Scapy instead of loading the entire file.
- Applies configurable upload, frame-count, processing-time, concurrency, and
  result-retention limits.
- Separates analyses using random capture IDs and temporary in-memory storage.
- Deletes the temporary raw upload after processing.
- Produces deterministic device, conversation, story, and timeline ordering.
- Clearly reports partial analysis when a frame or time limit is reached.
- Uses evidence-based wording for port-associated traffic and avoids declaring
  encryption, session establishment, or maliciousness without supporting data.
- Includes a deterministic synthetic capture built from documentation-only IP
  address ranges.
- Ships with backend tests, frontend linting/build checks, and GitHub Actions CI.

## Application views

| View | Purpose |
| --- | --- |
| Overview | Capture totals, protocol mix, processing status, findings, and shortcuts. |
| Devices | Endpoint activity, observed protocols, ports, byte counts, and time range. |
| Connections | Bidirectional conversations grouped by endpoint pair and protocol label. |
| Timeline | Chronological packet activity with protocol and endpoint filters. |
| Network Story | Plain-language summaries derived from conversation evidence. |
| Report | Printable capture summary and investigation findings. |

## Screenshots

| Overview | Device investigation |
| --- | --- |
| ![PacketLens populated overview](screenshots/01-overview.png) | ![PacketLens device investigation](screenshots/02-devices.png) |
| **Activity timeline** | **Printable report** |
| ![PacketLens activity timeline](screenshots/04-timeline.png) | ![PacketLens printable report](screenshots/06-report.png) |

All screenshots use the deterministic synthetic fixture. The complete desktop
and mobile set is documented in [the screenshot guide](screenshots/README.md).

## Architecture

```mermaid
flowchart LR
    B[React + TypeScript frontend] -->|POST /upload| A[FastAPI API]
    A --> V[Size, extension, and header validation]
    V --> T[Temporary capture file]
    T --> P[Bounded Scapy PcapReader]
    P --> E[Analysis engines]
    E --> S[TTL in-memory capture store]
    S -->|capture_id| B
    B -->|GET /captures/:id/...| A
    A --> S
    T -. deleted after processing .-> X[(Removed)]
```

The deployed backend intentionally uses one worker because capture results are
stored in process memory. See [Architecture](docs/architecture.md) for the full
data flow and trust boundaries.

## Technology

- **Backend:** Python 3.12, FastAPI, Pydantic, Scapy, Uvicorn
- **Frontend:** React 19, TypeScript, Vite, React Query, Recharts
- **Quality:** Pytest, ESLint, TypeScript build, GitHub Actions
- **Deployment:** Render Blueprint with a static frontend and single-worker API

## Run locally

### Prerequisites

- Python 3.12
- Node.js 22 and npm
- Git

### 1. Backend

From the repository root:

```bash
python -m venv backend/.venv
```

Activate the environment:

```powershell
# Windows PowerShell
.\backend\.venv\Scripts\Activate.ps1
```

```bash
# macOS/Linux
source backend/.venv/bin/activate
```

Install dependencies and start the API:

```bash
python -m pip install --upgrade pip
python -m pip install -r backend/requirements-dev.txt
python -m uvicorn backend.app.api.main:app --reload --host 127.0.0.1 --port 8000
```

Useful endpoints:

- API status: `http://127.0.0.1:8000/`
- Health check: `http://127.0.0.1:8000/healthz`
- Interactive API docs: `http://127.0.0.1:8000/docs`

### 2. Frontend

In another terminal:

```bash
cd frontend
npm ci
npm run dev
```

Open `http://localhost:5173` and either load the built-in sample or upload
`sample_pcaps/test.pcap`.

## Verification

Backend:

```bash
python -m compileall -q backend
python -m pytest backend/tests -q
```

Frontend:

```bash
cd frontend
npm run lint
npm run build
```

The same checks run in `.github/workflows/ci.yml` on pushes and pull requests.

## API summary

| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/upload` | Validate, parse, analyze, and return an initial result plus `capture_id`. |
| `GET` | `/captures/{capture_id}/devices` | Return the complete device list. |
| `GET` | `/captures/{capture_id}/conversations` | Return the complete conversation list. |
| `GET` | `/captures/{capture_id}/story` | Return the complete network story. |
| `GET` | `/captures/{capture_id}/timeline` | Return the complete timeline. |
| `GET` | `/healthz` | Deployment health check. |

Large JSON responses are gzip-compressed when the client supports it.

## Default safety limits

| Limit | Default |
| --- | ---: |
| Upload size | 50 MB |
| Frames processed | 25,000 |
| Parse deadline | 15 seconds |
| Concurrent analyses | 1 |
| Stored capture results | 5 |
| Result lifetime | 30 minutes |

All limits are configurable through environment variables documented in
[Deployment](docs/deployment.md).

## Data handling

### Local use

The capture is written to a temporary file while it is parsed, then deleted in
the upload request's cleanup path. Analysis results remain only in the backend
process memory until they expire or the process stops. PacketLens has no user
accounts and no database.

### Hosted use

A hosted deployment receives the capture over the network and processes it on
the hosting provider's infrastructure. The same temporary-file deletion and
in-memory expiry behavior applies, but this is not equivalent to local-only
processing. Use only non-sensitive captures on the public demo.

## Important limitations

- PacketLens currently analyzes IPv4 packets; ARP, IPv6, and other unsupported
  frames are counted as unsupported and skipped.
- Application labels such as DNS, HTTP, HTTPS, or SSH are inferred from ports.
  PacketLens does not inspect or decrypt application payloads.
- It is an analysis and learning tool, not an IDS, malware detector, or proof of
  compromise.
- Conversations are reconstructed from observed endpoint and protocol metadata;
  they are not full TCP stream reassembly.
- Results are temporary. Expired IDs and backend restarts require a new upload.
- The default single-worker architecture is intentional and not designed for
  high-volume multi-tenant production use.

## Documentation

- [Architecture and data flow](docs/architecture.md)
- [Deployment guide](docs/deployment.md)
- [Production-style smoke test](docs/smoke-test.md)
- [Portfolio and resume notes](docs/portfolio.md)
- [Release checklist](docs/release-checklist.md)
- [Screenshot capture guide](screenshots/README.md)
- [Security policy](SECURITY.md)
- [Contributing guide](CONTRIBUTING.md)

## Synthetic fixture

`sample_pcaps/test.pcap` contains eight deterministic packets using addresses
reserved for documentation. Regenerate the capture and matching frontend sample
response with:

```bash
python -m backend.tests.fixtures.generate_synthetic_capture
```

Never replace the public fixture with a real capture.

## License

PacketLens is available under the [MIT License](LICENSE).
