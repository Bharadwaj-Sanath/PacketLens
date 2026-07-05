# PacketLens Frontend



PacketLens is a React 19 + Vite frontend for local PCAP analysis. It presents capture intelligence across six live routes: Overview, Devices, Connections, Timeline, Network Story, and Report.



## Visual System



The app uses the PacketLens dark identity defined in `src/index.css`: purple `#8b5cf6`, cyan `#22d3ee`, grouped START / INVESTIGATE / EXPLAIN navigation, the `PL` mark, and shared primitives such as `PageState`, `StatCard`, and `UploadZone`.



## Commands



```bash

npm run lint

npm run build

npm run dev

```



The frontend expects the FastAPI backend during real uploads, and includes `public/test_upload_response.json` so the Overview sample action can demonstrate the populated analysis state without changing backend contracts.

