# PacketLens portfolio notes

## One-line description

PacketLens is a full-stack PCAP investigation application that reconstructs
network activity into flows, protocol events, packet evidence, narrative views,
and a recorded communication replay.

## Resume bullets

- Built PacketLens with FastAPI, React, and TypeScript to analyze PCAP/PCAPNG
  captures into endpoint profiles, bidirectional flows, reconstructed TCP/DNS/
  ICMP/SIP/HTTP events, packet evidence, reports, and a visual network replay.
- Engineered bounded incremental parsing across common capture link types with
  upload/header validation, frame and time limits, raw-file cleanup, temporary
  capture isolation, explicit unsupported-frame accounting, and deterministic
  results.
- Created a 48-frame documentation-safe demo capture and automated backend,
  frontend, usability, reconstruction, replay, release, and hosted smoke checks.

## Thirty-second interview explanation

> I built PacketLens because Wireshark is excellent for experts but a beginner
> can struggle to turn thousands of frames into a clear sequence of events. The
> backend reads PCAP and PCAPNG incrementally, decodes supported packet metadata,
> groups flows, and correlates evidence-backed events such as TCP handshakes,
> DNS responses, ICMP replies, SIP DTMF, and HTTP transactions. Every event links
> to packet numbers. The React frontend provides Overview, Endpoints, Flows,
> Timeline, Replay, Network Story, and Report views while avoiding claims that
> the capture cannot prove.

## Strong discussion points

### Why not replace Wireshark?

PacketLens is a guided interpretation layer, not a full dissector suite. It
helps users understand the capture and then exposes the packet evidence that
can be verified in Wireshark or TShark.

### What algorithm does it use?

It uses deterministic parsing, tuple-based flow aggregation, protocol-specific
correlation keys, ordered state machines, and transparent review thresholds.
It is not a machine-learning malware classifier.

### Why incremental parsing?

Raw capture readers allow PacketLens to stop at a frame limit or deadline and
avoid loading an unbounded capture into memory.

### Why separate flow evidence and higher-level coverage?

Every supported packet can be assigned to a flow even when the capture lacks
enough evidence to reconstruct a transaction. Reporting the two coverage values
separately avoids claiming that every packet produced a high-level event.

### Why one backend worker?

Results are held in process memory under random expiring capture IDs. Multiple
workers would not share those result sets. Shared storage and authentication
would be required before scaling horizontally.

### What remains outside scope?

- encrypted-payload decryption;
- Wireshark-scale protocol dissectors;
- arbitrary TCP stream reassembly;
- authenticated multi-user storage;
- live capture or active network monitoring;
- high-volume multi-tenant production operation.

## Repository proof

- deterministic synthetic PCAP and fully generated offline demo response;
- parser and reconstruction tests across TCP, DNS, ICMP, fragments, SIP/DTMF,
  HTTP, CMP, ARP, IPv6, mixed link types, malformed input, and resource limits;
- exact event-to-packet evidence endpoints;
- frontend lint and TypeScript production build;
- usability, replay, release, and six-capture regression scripts;
- Render Blueprint, deployment documentation, and production smoke test.
