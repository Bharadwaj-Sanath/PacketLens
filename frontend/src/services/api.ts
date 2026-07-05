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
    timeout: 30000,
});

export default api;
