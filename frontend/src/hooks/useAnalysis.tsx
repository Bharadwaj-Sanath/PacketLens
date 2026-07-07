/* eslint-disable react-refresh/only-export-components */

import {
    createContext,
    useContext,
    useCallback,
    useRef,
    useState,
    type ReactNode,
} from "react";

import type { UploadResponse } from "../types/analysis";

type AnalysisContextType = {
    data: UploadResponse | null;
    notice: string | null;
    setData: (data: UploadResponse | null) => void;
    clearUnavailableCapture: (captureId: string) => void;
};

const AnalysisContext = createContext<AnalysisContextType | null>(null);

const STORAGE_KEY = "packetlens.analysis";
const CAPTURE_UNAVAILABLE_NOTICE =
    "The previous capture expired or the backend restarted. Upload the PCAP again.";

function removeStoredAnalysis(): void {
    if (typeof window === "undefined") {
        return;
    }

    try {
        window.sessionStorage.removeItem(STORAGE_KEY);
    } catch {
        // Storage may be unavailable because of browser privacy settings.
        // The application should continue using in-memory state.
    }
}

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null;
}

function isStoredAnalysis(value: unknown): value is UploadResponse {
    if (!isRecord(value)) {
        return false;
    }

    if (!Object.prototype.hasOwnProperty.call(value, "capture_id")) {
        return false;
    }

    const captureId = value.capture_id;

    return (
        (captureId === null ||
            (typeof captureId === "string" && captureId.length > 0)) &&
        typeof value.filename === "string" &&
        isRecord(value.analysis) &&
        isRecord(value.capture_summary) &&
        Array.isArray(value.devices) &&
        Array.isArray(value.conversations) &&
        isRecord(value.reconstruction) &&
        Array.isArray(value.events) &&
        Array.isArray(value.story) &&
        Array.isArray(value.timeline) &&
        isRecord(value.processing)
    );
}

function getStoredAnalysis(): UploadResponse | null {
    if (typeof window === "undefined") {
        return null;
    }

    try {
        const stored = window.sessionStorage.getItem(STORAGE_KEY);

        if (!stored) {
            return null;
        }

        const parsed: unknown = JSON.parse(stored);

        if (!isStoredAnalysis(parsed)) {
            removeStoredAnalysis();
            return null;
        }

        return parsed;
    } catch {
        removeStoredAnalysis();
        return null;
    }
}

export function AnalysisProvider({ children }: { children: ReactNode }) {
    const [data, setDataState] = useState<UploadResponse | null>(
        getStoredAnalysis
    );
    const [notice, setNotice] = useState<string | null>(null);
    const dataRef = useRef(data);

    const setData = useCallback((nextData: UploadResponse | null) => {
        dataRef.current = nextData;
        setDataState(nextData);
        setNotice(null);

        if (typeof window === "undefined") {
            return;
        }

        if (nextData) {
            try {
                window.sessionStorage.setItem(
                    STORAGE_KEY,
                    JSON.stringify(nextData)
                );
            } catch {
                // Keep the current analysis in memory, but remove any older
                // persisted response so a refresh cannot restore stale data.
                removeStoredAnalysis();
            }

            return;
        }

        removeStoredAnalysis();
    }, []);

    const clearUnavailableCapture = useCallback((captureId: string) => {
        if (dataRef.current?.capture_id !== captureId) {
            return;
        }

        dataRef.current = null;
        setDataState(null);
        setNotice(CAPTURE_UNAVAILABLE_NOTICE);
        removeStoredAnalysis();
    }, []);

    return (
        <AnalysisContext.Provider
            value={{
                data,
                notice,
                setData,
                clearUnavailableCapture,
            }}
        >
            {children}
        </AnalysisContext.Provider>
    );
}

export function useAnalysis() {
    const context = useContext(AnalysisContext);

    if (!context) {
        throw new Error(
            "useAnalysis must be used inside AnalysisProvider"
        );
    }

    return context;
}
