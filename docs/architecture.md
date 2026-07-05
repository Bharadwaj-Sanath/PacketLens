# PacketLens architecture

## System overview

PacketLens is a two-service application:

1. A React and TypeScript single-page application presents the analysis.
2. A FastAPI service validates, parses, analyzes, and temporarily stores results.

```mermaid
flowchart TB
    subgraph Browser
        UI[React UI]
        Q[React Query cache]
        SS[Session storage\ncurrent capture metadata]
        UI <--> Q
        UI <--> SS
    end

    subgraph API[FastAPI process - one worker]
        M[Request size middleware]
        U[Upload endpoint]
        TP[Thread-pool analysis]
        CS[TTL capture store]
        R[Capture result endpoints]
        M --> U
        U --> TP
        TP --> CS
        R --> CS
    end

    subgraph Processing
        H[Extension and magic-byte validation]
        F[Temporary file]
        P[Incremental PcapReader]
        A[Summary, device, conversation,\nstory, and timeline engines]
        H --> F --> P --> A
    end

    UI -->|POST /upload| M
    U --> H
    A --> TP
    TP -->|capture_id + initial slices| UI
    Q -->|GET /captures/:id/...| R
    F -. deleted in finally .-> D[(Removed)]
```

## Upload lifecycle

1. Request middleware rejects a clearly oversized `Content-Length` before
   multipart parsing.
2. The upload endpoint accepts only `.pcap` and `.pcapng` extensions.
3. The first four bytes must match a supported PCAP or PCAPNG magic value.
4. The body is copied to a temporary file in bounded chunks while enforcing the
   authoritative per-file byte limit.
5. A non-blocking semaphore reserves analysis capacity. A busy service returns
   `503` and `Retry-After` instead of building an unbounded queue.
6. Scapy `PcapReader` reads frames incrementally in a worker thread.
7. Parsing stops at the configured frame limit or deadline and records partial
   result metadata.
8. Analysis engines build summary, device, conversation, story, and timeline
   data from supported IPv4 packets.
9. The result receives a random URL-safe capture ID and is stored in a locked,
   process-local, TTL store.
10. The raw temporary file is removed in cleanup whether processing succeeds or
    fails.

## Result retrieval

The upload response contains compact initial slices for the overview. The
frontend uses the capture ID to retrieve complete devices, conversations, story,
and timeline lists. React Query keys include the capture ID so results from
separate uploads cannot share a cache entry.

Expired or unknown capture IDs return `404`. The frontend clears stale session
state and asks the user to upload again.

## Analysis model

### Packet model

PacketLens currently records:

- timestamp;
- IPv4 source and destination;
- protocol label;
- TCP or UDP source and destination ports when present;
- observed frame length.

ARP, IPv6, and other unsupported frames are skipped from analysis but included
in processing metadata as unsupported frames.

### Conversation model

A conversation groups packets by an unordered endpoint pair and protocol label.
This supports bidirectional byte, packet, and duration summaries. It is not TCP
stream reconstruction and does not validate application-layer sessions.

### Protocol labels

DNS, HTTP, HTTPS, and SSH are port-associated labels. They are useful navigation
hints, not payload-derived proof. User-facing text deliberately uses terms such
as "associated with" rather than claiming encryption, session establishment,
query direction, or malicious behavior.

## Trust boundaries

| Boundary | Control |
| --- | --- |
| Browser to API | CORS allowlist, HTTPS at hosting layer, file and request limits. |
| Untrusted upload to parser | Extension and magic validation, bounded streaming, frame and time limits. |
| CPU-heavy parser to async API | Thread-pool execution and bounded concurrent analyses. |
| One user's result to another | Random capture IDs and capture-specific API routes. |
| Temporary data lifetime | Raw file deletion, result TTL, maximum in-memory result count. |

Capture IDs are access tokens by possession, not authenticated identities. The
public deployment is therefore a demonstration service, not a secure
multi-tenant evidence platform.

## Why one backend worker

The capture store is process-local. Multiple Uvicorn workers would each have an
independent store, so a request could upload to one worker and fetch from another
worker that does not know the capture ID. Render is therefore configured with
`--workers 1`.

Scaling beyond one process requires shared storage plus an explicit ownership or
authentication model.

## Operational defaults

- 50 MB maximum uploaded file
- 25,000 maximum processed frames
- 15-second parse deadline
- one concurrent analysis
- five stored results
- 30-minute result TTL

See [Deployment](deployment.md) for environment variables and hosting behavior.
