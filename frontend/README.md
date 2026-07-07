# PacketLens frontend

React 19 and TypeScript interface for PacketLens v0.2.0.

Routes:

- `/dashboard` - Overview and upload/demo entry point
- `/devices` - Endpoints
- `/connections` - Flows
- `/timeline` - reconstructed, summary, and raw event evidence
- `/replay` - recorded communication replay
- `/story` - Network Story
- `/report` - printable/PDF report and JSON export

## Development

```powershell
npm ci
npm run dev
```

The local API defaults to `http://127.0.0.1:8000`. Override it with
`VITE_API_URL`.

## Production build

```powershell
npm run lint
npm run build
npm run preview
```

The built-in demo is loaded from `/demo_capture_response.json` and does not
require the API.
