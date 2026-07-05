# PacketLens frontend

React 19 and TypeScript frontend for PacketLens. It provides Overview, Devices,
Connections, Timeline, Network Story, and Report routes, uses React Query for
capture-specific API data, and includes a built-in synthetic sample response.

## Commands

```bash
npm ci
npm run dev
npm run lint
npm run build
npm run preview
```

Local development reads `VITE_API_URL` from `.env` and defaults to
`http://127.0.0.1:8000`. Production Render deployments receive `VITE_API_HOST`
from `render.yaml`.

See the root [README](../README.md) for full setup, architecture, privacy,
limitations, and deployment documentation.
