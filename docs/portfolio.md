# PacketLens portfolio notes

## One-line description

PacketLens is a full-stack PCAP analysis application that converts raw network
captures into deterministic device, conversation, timeline, and narrative views
while enforcing bounded parsing and temporary per-capture isolation.

## Resume bullets

Use two or three bullets, depending on available space:

- Built PacketLens, a React/TypeScript and FastAPI application that analyzes
  PCAP/PCAPNG files into capture metrics, device profiles, bidirectional
  conversations, timelines, plain-language network stories, and reports.
- Engineered bounded incremental parsing with Scapy, upload/header validation,
  frame and time limits, non-blocking concurrency control, immediate temporary
  file cleanup, and expiring random capture IDs for isolated result retrieval.
- Added deterministic analysis output, evidence-based protocol wording, gzip
  responses, route-level code splitting, automated backend/frontend CI, and a
  regression suite covering malformed, oversized, concurrent, expired, and
  hostile-input cases.

## Thirty-second interview explanation

> I built PacketLens to make packet captures easier to investigate without
> pretending that port metadata proves more than it does. The backend validates
> PCAP and PCAPNG uploads, parses incrementally under frame and time limits, and
> builds deterministic summaries, devices, conversations, stories, and timeline
> data. Each upload gets an expiring random capture ID, raw files are deleted
> after processing, and the API rejects overload rather than queueing forever.
> The React frontend turns that output into six investigation views, and the
> repository includes CI, deployment configuration, and regression tests.

## Strong discussion points

### Why incremental parsing?

`rdpcap()` loads the entire capture into memory. PacketLens uses `PcapReader` so
it can stop at a frame limit or deadline and avoid unbounded memory growth.

### Why random capture IDs?

A single global result lets one upload overwrite another. Capture-specific IDs
separate browser caches and API routes while allowing temporary stateless
navigation from the frontend.

### Why a single worker?

The result store is in process memory. Multiple workers would not share capture
IDs. The deployment stays single-worker until shared storage and authentication
are deliberately introduced.

### Why neutral protocol wording?

Port 443 suggests HTTPS-associated traffic but does not prove encryption or a
successfully established application session. PacketLens keeps claims tied to
observed metadata.

### What would you add next?

- authenticated ownership and shared storage for multi-user deployments;
- IPv6 and ARP analysis;
- packet pagination or server-side aggregation for very large timelines;
- richer protocol parsing using payload-aware dissectors;
- observability, rate limiting, and durable audit logs for production use.

## Proof available in the repository

- synthetic reproducible capture and generated sample response;
- backend regression tests for parsing, isolation, expiry, limits, overload,
  determinism, payload size, and wording;
- complete frontend lint and production build;
- GitHub Actions workflow;
- Render Blueprint and health check;
- phase tags documenting the project's engineering progression.
