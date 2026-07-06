import axios from "axios";

function resolveApiBaseUrl(): string {
    const explicitUrl = import.meta.env.VITE_API_URL?.trim();

    if (explicitUrl) {
        return explicitUrl.replace(/\/+$/, "");
    }

    const deploymentHost = import.meta.env.VITE_API_HOST?.trim();

    if (deploymentHost) {
        const normalizedHost = /^https?:\/\//i.test(deploymentHost)
            ? deploymentHost
            : `https://${deploymentHost}`;

        return normalizedHost.replace(/\/+$/, "");
    }

    return "http://127.0.0.1:8000";
}

const api = axios.create({
    baseURL: resolveApiBaseUrl(),
    // Render free services can require a cold start before the first request.
    // Keep the client bounded, but allow enough time for that documented wake.
    timeout: 120000,
});

export async function warmApi(): Promise<void> {
    try {
        await api.get("/healthz", { timeout: 120000 });
    } catch {
        // Warming is best-effort. Upload and query requests still surface their
        // own controlled errors if the API remains unavailable.
    }
}

export default api;
