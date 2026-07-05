import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import "./index.css";

import App from "./App";

import { AnalysisProvider } from "./hooks/useAnalysis";

const queryClient = new QueryClient();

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
