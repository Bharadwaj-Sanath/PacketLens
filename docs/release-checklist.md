# PacketLens v0.2.0 release checklist

## Repository

- [ ] Confirm the working tree is clean.
- [ ] Confirm only `sample_pcaps/packetlens-demo.pcap` is tracked as a capture.
- [ ] Confirm virtual environments, `node_modules`, `dist`, private captures,
      logs, and local audit reports are absent.
- [ ] Regenerate the demo fixture and confirm no unexpected changes.
- [ ] Run the audit-marker test and inspect `git ls-files`.

## Quality gate

- [ ] `python -m compileall -q backend scripts`
- [ ] `python -m pytest backend/tests -q`
- [ ] `python scripts/e3_typography_audit.py`
- [ ] `python scripts/e3_usability_audit.py`
- [ ] `python scripts/e4_playback_audit.py`
- [ ] `python scripts/e5_release_audit.py`
- [ ] `npm ci`, `npm run lint`, and `npm run build` in `frontend`
- [ ] `git diff --check`

## Manual product check

- [ ] Load the built-in demo from an empty dashboard.
- [ ] Open Overview, Endpoints, Flows, Timeline, Replay, Story, and Report.
- [ ] Verify direct refresh on `/timeline`, `/replay`, and `/report`.
- [ ] Verify event-to-packet navigation and clear current analysis.
- [ ] Export JSON and confirm valid structured output.
- [ ] Print to PDF and inspect all values for clipping or overlap.
- [ ] Upload several unrelated PCAP/PCAPNG captures.

## Deployment

- [ ] Push the feature branch and open/merge the pull request.
- [ ] Confirm GitHub Actions passes.
- [ ] Deploy both Render services from `render.yaml`.
- [ ] Run the hosted release smoke test with a 120-second timeout.
- [ ] Record local and hosted timing output separately.
- [ ] Check browser console/network for CORS or mixed-content errors.
- [ ] Tag the verified main commit as `v0.2.0`.
- [ ] Publish `docs/releases/v0.2.0.md` as the release notes.
