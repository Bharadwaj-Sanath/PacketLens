/* eslint-disable react-refresh/only-export-components */

import {
    createContext,
    useContext,
    useCallback,
    useState,
    type ReactNode,
} from "react";

import type { UploadResponse } from "../types/analysis";

type AnalysisContextType = {
    data: UploadResponse | null;
    setData: (data: UploadResponse | null) => void;
};

const AnalysisContext = createContext<AnalysisContextType | null>(null);

const STORAGE_KEY = "packetlens.analysis";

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

function getStoredAnalysis(): UploadResponse | null {
    if (typeof window === "undefined") {
        return null;
    }

    try {
        const stored = window.sessionStorage.getItem(STORAGE_KEY);
        return stored ? (JSON.parse(stored) as UploadResponse) : null;
    } catch {
        removeStoredAnalysis();
        return null;
    }
}

export function AnalysisProvider({ children }: { children: ReactNode }) {
    const [data, setDataState] = useState<UploadResponse | null>(
        getStoredAnalysis
    );

    const setData = useCallback((nextData: UploadResponse | null) => {
        setDataState(nextData);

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

    return (
        <AnalysisContext.Provider
            value={{
                data,
                setData,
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
