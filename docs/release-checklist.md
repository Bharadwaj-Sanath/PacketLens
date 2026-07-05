# Public release checklist

## Repository safety

- [ ] Create the public repository from a fresh sanitized history.
- [ ] Confirm `.git`, virtual environments, `node_modules`, build output, logs,
      local reports, and private captures are absent.
- [ ] Confirm the only tracked capture is `sample_pcaps/test.pcap`.
- [ ] Regenerate the sample fixture and verify no tracked changes appear.
- [ ] Search tracked files for personal paths, tokens, passwords, private IP
      commentary, email addresses, and old deployment hostnames.
- [ ] Review `git ls-files` before the first push.
- [ ] Enable GitHub secret scanning and private vulnerability reporting when
      available for the repository.

## Quality gate

- [ ] Create a fresh Python virtual environment.
- [ ] Install `backend/requirements-dev.txt`.
- [ ] Run `python -m compileall -q backend`.
- [ ] Run `python -m pytest backend/tests -q`.
- [ ] Run `npm ci`, `npm run lint`, and `npm run build` in `frontend`.
- [ ] Confirm GitHub Actions passes on the public repository.
- [ ] Confirm `git diff --check` and `git status --short` are clean.

## Documentation

- [ ] Replace any temporary live-demo placeholder in the README.
- [ ] Add curated screenshots produced only from the synthetic fixture.
- [ ] Verify README links and Mermaid diagrams render on GitHub.
- [ ] Confirm limitations and data-handling language remain accurate.
- [ ] Confirm the MIT copyright name and year are correct.

## GitHub repository settings

Suggested description:

> Full-stack PCAP analyzer with bounded Scapy parsing, FastAPI, React, temporary
> capture isolation, and evidence-based network investigation views.

Suggested topics:

```text
cybersecurity
pcap
packet-analysis
network-analysis
network-security
fastapi
scapy
react
typescript
vite
digital-forensics
```

- [ ] Set the repository website to the deployed frontend URL.
- [ ] Enable Issues and private vulnerability reporting.
- [ ] Protect the default branch after the initial release when practical.

## Deployment smoke test

- [ ] Deploy both services from `render.yaml`.
- [ ] Verify the API `/healthz` endpoint.
- [ ] Open the frontend using a private/incognito browser session.
- [ ] Load the built-in sample.
- [ ] Upload `sample_pcaps/test.pcap`.
- [ ] Open every route and verify direct-route refreshes.
- [ ] Verify an expired or restarted capture shows the upload-again state.
- [ ] Verify an unsupported extension, malformed capture, and oversized request
      receive controlled errors.
- [ ] Run `python scripts/release_smoke.py` against the deployed API and frontend.
- [ ] Check browser console and network panel for CORS or mixed-content errors.

## Release evidence

- [ ] Capture desktop and mobile screenshots using the synthetic fixture.
- [ ] Record the final backend test count and frontend bundle output.
- [ ] Create a `v0.1.0` release tag from the sanitized public history.
- [ ] Add release notes summarizing architecture, security controls,
      limitations, and deployment behavior.
- [ ] Update the resume and LinkedIn project entry with the repository and live
      demo links only after both are public and verified.
