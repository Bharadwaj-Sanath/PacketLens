# PacketLens

PacketLens turns `.pcap` and `.pcapng` files into an evidence-backed network
investigation workspace. It reads capture containers incrementally, classifies
supported frames, rebuilds bidirectional flows, correlates protocol events, and
links every conclusion back to packet numbers.

PacketLens is a learning and portfolio project. It does **not** decide that a
capture is malicious, replace Wireshark, or decrypt protected traffic.

> **Privacy warning:** packet captures can contain credentials, identifiers,
> internal addresses, hostnames, and application payloads. Use the built-in
> synthetic demo for public demonstrations. Do not upload sensitive captures to
> a public deployment.

## Public deployment

- Application: `https://packetlens-web.onrender.com`
- API: `https://packetlens-api.onrender.com`
- API documentation: `https://packetlens-api.onrender.com/docs`

The frontend is a static site. The hosted API may need time to wake after an
idle period. The built-in demo is bundled with the frontend and loads without
waiting for the API.

## What v0.2.0 includes

- Incremental PCAP and PCAPNG parsing with explicit frame coverage.
- Ethernet, VLAN, PPPoE, loopback, raw IP, and Linux cooked capture handling.
- IPv4, IPv6, ARP, TCP, UDP, ICMP, and ICMPv6 packet records where supported.
- Payload-confirmed DNS, SSDP, SIP, HTTP, and CMP-over-HTTP labels.
- Port-associated labels that remain clearly marked as inferred.
- Bidirectional flow reconstruction with observed direction counts.
- TCP handshake, session, FIN-close, partial-session, and reset events.
- DNS query/response and ICMP echo request/reply correlation.
- IPv4 fragment-set coverage, gap, overlap, duplicate, and completion evidence.
- SIP call, transaction, ACK, INFO DTMF, and BYE reconstruction.
- HTTP request/response and CMP-over-HTTP transaction reconstruction.
- Exact supporting packet references for reconstructed events.
- Beginner-first Overview, Endpoints, Flows, Timeline, Replay, Story, and Report
  views.
- Recorded network replay with endpoint nodes and current-window communication.
- Printable/PDF report view and machine-readable JSON export.
- Temporary isolated capture IDs, upload limits, parse limits, result TTL, and
  raw-upload deletion.

## Application views

| View | Purpose |
| --- | --- |
| Overview | Capture totals, coverage, traffic classifications, review observations, and investigation shortcuts. |
| Endpoints | Observed address entities, protocols, ports, traffic totals, and related flows. |
| Flows | Bidirectional communication grouped by socket pair and traffic classification. |
| Timeline | Reconstructed protocol events, activity buckets, raw packet events, and packet evidence. |
| Replay | Recorded-time communication map driven by packet timestamps; not live traffic. |
| Network Story | Plain-English narrative generated from statistics, flows, and reconstructed evidence. |
| Report | Printable browser/PDF report and JSON export. |

## Architecture

```mermaid
flowchart LR
    F[React + TypeScript frontend] -->|POST /upload| A[FastAPI API]
    A --> V[Extension, size and capture-header validation]
    V --> T[Temporary upload file]
    T --> P[Bounded incremental capture parser]
    P --> M[PacketInfo records + coverage accounting]
    M --> E[Flow, device, story, timeline and reconstruction engines]
    E --> S[TTL in-memory capture store]
    S -->|capture-specific GET endpoints| F
    T -. deleted in request cleanup .-> X[(Removed)]
```

The deployed API intentionally uses one worker because capture results are kept
in process memory. See [Architecture](docs/architecture.md) for details.

## Technology

- Backend: Python 3.12, FastAPI, Pydantic, Scapy capture readers, Uvicorn
- Frontend: React 19, TypeScript, Vite, React Query, Recharts, Framer Motion
- Quality: Pytest, ESLint, TypeScript production build, deterministic audits
- Deployment: Render Blueprint with a static frontend and one-worker API

## Run locally

### Backend

From the repository root:

```powershell
python -m venv backend/.venv
& ".\backend\.venv\Scripts\python.exe" -m pip install --upgrade pip
& ".\backend\.venv\Scripts\python.exe" -m pip install -r backend/requirements-dev.txt
& ".\backend\.venv\Scripts\python.exe" -m uvicorn backend.app.api.main:app --reload
```

API endpoints:

- Status: `http://127.0.0.1:8000/`
- Health: `http://127.0.0.1:8000/healthz`
- OpenAPI: `http://127.0.0.1:8000/docs`

### Frontend

In a second terminal:

```powershell
Set-Location frontend
npm ci
npm run dev
```

Open `http://localhost:5173/dashboard`.

## Verification

```powershell
& ".\backend\.venv\Scripts\python.exe" -m compileall -q backend scripts
& ".\backend\.venv\Scripts\python.exe" -m pytest backend/tests -q
& ".\backend\.venv\Scripts\python.exe" .\scripts\e3_typography_audit.py
& ".\backend\.venv\Scripts\python.exe" .\scripts\e3_usability_audit.py
& ".\backend\.venv\Scripts\python.exe" .\scripts\e4_playback_audit.py
& ".\backend\.venv\Scripts\python.exe" .\scripts\e5_release_audit.py

Set-Location frontend
npm run lint
npm run build
```

## Curated demo capture

`sample_pcaps/packetlens-demo.pcap` is a deterministic 48-frame, 16.38-second
synthetic capture built only from documentation address ranges and a standard
multicast address. It demonstrates:

- ARP discovery
- three DNS transactions, including NXDOMAIN
- a complete HTTP transaction and graceful TCP close
- a TLS/HTTPS-associated session ending in reset
- three ICMP echo transactions
- SSDP discovery
- a small QUIC-associated burst
- a SIP call with INFO DTMF digit `5` and BYE termination
- an incomplete SSH-associated connection attempt

The bundled frontend response contains the complete endpoint, flow, timeline,
story, and reconstructed-event data so every view works without an API call.
Regenerate both files with:

```powershell
& ".\backend\.venv\Scripts\python.exe" -m backend.tests.fixtures.generate_synthetic_capture
```

Never replace the public fixture with a real capture.

## API summary

| Method | Endpoint | Description |
| --- | --- | --- |
| POST | `/upload` | Validate, parse, analyze, store temporarily, and return the initial result. |
| GET | `/captures/{id}/devices` | Complete observed endpoint list. |
| GET | `/captures/{id}/conversations` | Complete flow list. |
| GET | `/captures/{id}/story` | Complete generated story events. |
| GET | `/captures/{id}/timeline` | Complete packet timeline. |
| GET | `/captures/{id}/reconstruction` | Reconstruction coverage and event counts. |
| GET | `/captures/{id}/events` | Complete reconstructed-event list. |
| GET | `/captures/{id}/events/{event_id}` | One reconstructed event and its evidence references. |
| GET | `/captures/{id}/packets/{number}` | One parsed packet record. |
| GET | `/healthz` | Deployment health check. |

Large JSON responses are gzip-compressed when supported by the client.

## Default safety limits

| Limit | Default |
| --- | ---: |
| Upload size | 50 MB |
| Frames processed | 25,000 |
| Parse deadline | 15 seconds |
| Concurrent analyses | 1 |
| Stored capture results | 5 |
| Result lifetime | 30 minutes |

## Data handling

The uploaded capture is written to a temporary file only while parsing and is
removed in the upload request's cleanup path. Parsed results remain in the API
process memory until expiry or restart. PacketLens has no accounts and no
database.

A public deployment processes uploads on the hosting provider's infrastructure;
that is not equivalent to local-only analysis. Use non-sensitive captures only.

## Important limitations

- PacketLens supports common capture link types, not every libpcap link type.
  Unsupported frames remain counted and visible in coverage statistics.
- Payload parsing is deliberately narrow. It does not replace Wireshark's full
  dissector catalogue.
- Encrypted application payloads are not decrypted. Labels such as
  `TLS/HTTPS-associated`, `QUIC-associated`, or `SSH-associated` are based on
  observable port evidence unless payload confirmation is available.
- HTTP reconstruction handles packet-visible headers and contiguous
  Content-Length bodies. It does not implement arbitrary TCP stream reassembly,
  chunked-body decoding, or TLS decryption.
- SIP messages must be fully present in captured packet payloads; arbitrary SIP
  TCP-stream reassembly is not implemented.
- IPv4 fragment reconstruction validates captured fragment layout but does not
  decode a newly assembled application payload.
- Replay is a visualization of saved packet timestamps and aggregated traffic,
  not packet transmission or live monitoring.
- Results are temporary. Expired capture IDs and API restarts require a new
  upload.
- The one-worker, in-memory design is intended for a portfolio deployment, not
  high-volume multi-tenant production use.

## Documentation

- [Architecture](docs/architecture.md)
- [Deployment](docs/deployment.md)
- [Smoke testing](docs/smoke-test.md)
- [Release checklist](docs/release-checklist.md)
- [v0.2.0 release notes](docs/releases/v0.2.0.md)
- [Portfolio notes](docs/portfolio.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

PacketLens is available under the [MIT License](LICENSE).
