# Security policy

## Supported version

Security fixes are applied to the latest code on the default branch. Earlier
commits, phase tags, forks, and unofficial deployments are not supported.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting or a private Security Advisory for
the repository. Include:

- the affected endpoint or component;
- reproduction steps using a synthetic or redacted capture;
- the expected and observed behavior;
- impact and suggested mitigation, when known.

Do not publish exploit details, private captures, credentials, access tokens,
or personally identifiable data in a public issue. General hardening ideas and
non-sensitive bugs can be reported through normal issues.

## Data-handling expectations

Packet captures can contain sensitive network and application data. Reports
must use the repository's synthetic fixture or a fully sanitized reproducer.
Never attach a real organizational or personal capture to an issue.

PacketLens deletes its temporary raw upload after analysis and keeps derived
results in process memory for a limited period. A hosted instance still
processes uploads on third-party infrastructure, so the public demo must not be
used for confidential captures.

## Scope notes

PacketLens is a portfolio and educational analysis tool. It does not claim to
provide intrusion prevention, malware detection, payload decryption, secure
multi-tenant isolation, or durable evidence storage.
