const BYTE_UNITS = ["B", "KiB", "MiB", "GiB"];

export function formatBytes(bytes: number): string {
    if (!Number.isFinite(bytes) || bytes <= 0) {
        return "0 B";
    }

    const unitIndex = Math.min(
        Math.floor(Math.log(bytes) / Math.log(1024)),
        BYTE_UNITS.length - 1
    );

    const value = bytes / 1024 ** unitIndex;

    return `${value.toFixed(value >= 10 || unitIndex === 0 ? 0 : 1)} ${BYTE_UNITS[unitIndex]}`;
}

export function formatDuration(seconds: number): string {
    if (!Number.isFinite(seconds) || seconds < 0) {
        return "0 s";
    }

    if (seconds < 1) {
        return `${Math.round(seconds * 1000)} ms`;
    }

    if (seconds < 60) {
        return `${seconds.toFixed(seconds >= 10 ? 0 : 1)} s`;
    }

    const minutes = Math.floor(seconds / 60);
    const remainingSeconds = Math.round(seconds % 60);

    return `${minutes}m ${remainingSeconds}s`;
}

export function formatTimestamp(timestamp: number): string {
    if (!Number.isFinite(timestamp)) {
        return "Unknown";
    }

    return new Date(timestamp * 1000).toLocaleString();
}

export function formatNumber(value: number): string {
    return Number.isFinite(value) ? value.toLocaleString() : "0";
}

export function formatCount(
    value: number,
    singular: string,
    plural = `${singular}s`
): string {
    return `${formatNumber(value)} ${value === 1 ? singular : plural}`;
}

export function formatPercentage(value: number): string {
    if (!Number.isFinite(value) || value <= 0) {
        return "0%";
    }

    if (value < 0.1) {
        return "<0.1%";
    }

    return `${value.toFixed(value >= 10 ? 0 : 1)}%`;
}
