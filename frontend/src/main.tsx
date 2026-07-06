import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import "./index.css";

import App from "./App";

import { AnalysisProvider } from "./hooks/useAnalysis";
import { warmApi } from "./services/api";

const queryClient = new QueryClient();

// Start a free-host API wake-up as soon as the static application loads. This
// does not block the UI or the built-in sample capture.
void warmApi();

ReactDOM.createRoot(document.getElementById("root")!).render(
    <React.StrictMode>
        <QueryClientProvider client={queryClient}>
            <AnalysisProvider>
                <BrowserRouter>
                    <App />
                </BrowserRouter>
            </AnalysisProvider>
        </QueryClientProvider>
    </React.StrictMode>
);
