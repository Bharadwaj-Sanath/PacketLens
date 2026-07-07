import {
    lazy,
    Suspense,
} from "react";
import {
    Routes,
    Route,
    Navigate,
} from "react-router-dom";

import PageState from "./components/common/PageState";
import AppLayout from "./layouts/AppLayout";

const Dashboard = lazy(
    () => import("./pages/DashboardPolished")
);
const Devices = lazy(
    () => import("./pages/DevicesPage")
);
const Conversations = lazy(
    () => import("./pages/ConversationsPage")
);
const Timeline = lazy(
    () => import("./pages/TimelinePage")
);
const Replay = lazy(
    () => import("./pages/ReplayPage")
);
const Story = lazy(
    () => import("./pages/StoryPage")
);
const Reports = lazy(
    () => import("./pages/ReportsPage")
);

function RouteFallback() {
    return (
        <PageState title="Restoring PacketLens view">
            Loading this route and reconnecting it to the current analysis.
        </PageState>
    );
}

export default function App() {
    return (
        <Suspense fallback={<RouteFallback />}>
            <Routes>
                <Route element={<AppLayout />}>
                    <Route
                        path="/"
                        element={
                            <Navigate
                                to="/dashboard"
                                replace
                            />
                        }
                    />

                    <Route
                        path="/dashboard"
                        element={<Dashboard />}
                    />
                    <Route
                        path="/overview"
                        element={
                            <Navigate
                                to="/dashboard"
                                replace
                            />
                        }
                    />
                    <Route
                        path="/devices"
                        element={<Devices />}
                    />
                    <Route
                        path="/connections"
                        element={<Conversations />}
                    />
                    <Route
                        path="/conversations"
                        element={<Conversations />}
                    />
                    <Route
                        path="/timeline"
                        element={<Timeline />}
                    />
                    <Route
                        path="/replay"
                        element={<Replay />}
                    />
                    <Route
                        path="/story"
                        element={<Story />}
                    />
                    <Route
                        path="/report"
                        element={<Reports />}
                    />
                    <Route
                        path="/reports"
                        element={<Reports />}
                    />
                </Route>
            </Routes>
        </Suspense>
    );
}
