import {
    useEffect,
    useRef,
} from "react";
import {
    Outlet,
    useLocation,
} from "react-router-dom";

import Header from "../components/layout/Header";
import MobileNav from "../components/layout/MobileNav";
import Sidebar from "../components/layout/Sidebar";

export default function AppLayout() {
    const location = useLocation();

    const mainRef =
        useRef<HTMLElement>(null);

    /*
     * The application scrolls inside .app-main rather
     * than the browser window. Reset that container
     * whenever the route or query string changes.
     */
    useEffect(() => {
        mainRef.current?.scrollTo({
            top: 0,
            left: 0,
            behavior: "auto",
        });
    }, [
        location.pathname,
        location.search,
    ]);

    return (
        <div className="app-shell">
            <Sidebar />

            <section className="app-workspace">
                <Header />

                <main
                    ref={mainRef}
                    className="app-main"
                >
                    <div className="app-content">
                        <Outlet />
                    </div>
                </main>

                <MobileNav />
            </section>
        </div>
    );
}