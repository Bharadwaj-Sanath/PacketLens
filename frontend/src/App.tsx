import { Routes, Route, Navigate } from "react-router-dom";

import AppLayout from "./layouts/AppLayout";

import Dashboard from "./pages/DashboardPolished";
import Devices from "./pages/DevicesPage";
import Conversations from "./pages/ConversationsPage";
import Timeline from "./pages/TimelinePage";
import Story from "./pages/StoryPage";
import Reports from "./pages/ReportsPage";

export default function App() {
    return (
        <Routes>
            <Route element={<AppLayout />}>
                <Route path="/" element={<Navigate to="/dashboard" replace />} />

                <Route path="/dashboard" element={<Dashboard />} />
                <Route path="/overview" element={<Navigate to="/dashboard" replace />} />
                <Route path="/devices" element={<Devices />} />
                <Route path="/connections" element={<Conversations />} />
                <Route path="/conversations" element={<Conversations />} />
                <Route path="/timeline" element={<Timeline />} />
                <Route path="/story" element={<Story />} />
                <Route path="/report" element={<Reports />} />
                <Route path="/reports" element={<Reports />} />
            </Route>
        </Routes>
    );
}
