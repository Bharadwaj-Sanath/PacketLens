# PacketLens architecture

## Request lifecycle

1. The frontend sends one `.pcap` or `.pcapng` file to `POST /upload`.
2. FastAPI validates the extension, request size, capture magic bytes, and
   available analysis capacity.
3. The upload is streamed to a temporary file with a strict byte limit.
4. The parser reads frames incrementally with Scapy's raw capture readers and
   stops at the configured frame or time limit.
5. Supported link-layer and network-layer headers are decoded into `PacketInfo`
   records. Unsupported frames are counted rather than silently discarded.
6. Analysis engines produce statistics, endpoint profiles, flows, packet
   timeline events, narrative events, and evidence-backed reconstructed events.
7. Results are stored under a random capture ID in a TTL in-memory store.
8. The raw temporary upload is deleted in the request cleanup path.
9. The frontend fetches complete result collections through capture-specific
   endpoints.

## Parser coverage

PacketLens handles common Ethernet, VLAN, PPPoE, loopback, raw IP, Linux cooked
v1, and Linux cooked v2 frames. It decodes supported IPv4, IPv6, and ARP traffic
and records TCP, UDP, ICMP, and ICMPv6 metadata where present.

The parser performs narrow payload confirmation for DNS, SSDP, SIP, HTTP, and
CMP-over-HTTP. Port-only labels retain the `-associated` suffix.

## Reconstruction layer

The reconstruction engine works from packet records and flow directionality.
It currently produces:

- flow-observation evidence for every analyzed packet;
- TCP handshakes, sessions, FIN closure, partial closure, and reset events;
- DNS query/response and ICMP echo request/reply correlation;
- IPv4 fragment-set status and layout evidence;
- SIP transactions, call state, ACKs, INFO DTMF, and BYE termination;
- HTTP request/response and CMP-over-HTTP transactions.

Every event stores exact supporting packet numbers. Higher-level reconstruction
coverage is reported separately from flow-evidence coverage.

## Temporary result store

The API stores parsed results in process memory only. Entries expire after the
configured TTL and the store evicts old entries when its maximum size is
reached. A backend restart invalidates all capture IDs.

The deployed API therefore uses exactly one worker. Multiple workers would have
independent stores and cause follow-up requests to return inconsistent `404`
responses.

## Built-in demo

The frontend bundles a complete JSON response generated from
`sample_pcaps/packetlens-demo.pcap`. Its `capture_id` is `null`, so the frontend
uses the embedded complete arrays and does not call capture-specific endpoints.
This makes the first-use demo immediate and independent of hosted API cold
starts.

## Trust boundaries

- Capture bytes are untrusted input.
- The parser is bounded by upload, frame, time, and concurrency limits.
- The browser receives parsed metadata and packet-visible evidence, not the raw
  uploaded capture.
- The public demo must be treated as unsuitable for sensitive captures.
