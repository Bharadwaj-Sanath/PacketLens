import { NavLink } from "react-router-dom";

import { useAnalysis } from "../../hooks/useAnalysis";
import { formatCount, formatDuration } from "../../utils/format";
import { navigationGroups } from "./navigation";
import PacketLensMark from "./PacketLensMark";

export default function Sidebar() {
    const { data } = useAnalysis();

    return (
        <aside className="app-sidebar">
            <div className="sidebar-brand">
                <div className="sidebar-brand__logo">
                    <PacketLensMark />
                </div>

                <div className="sidebar-brand__text">
                    <h1>PacketLens</h1>
                    <p>PCAP ANALYSIS</p>
                </div>
            </div>

            <nav className="sidebar-navigation" aria-label="Primary navigation">
                {navigationGroups.map((group) => (
                    <section
                        key={group.label}
                        className="sidebar-navigation__group"
                    >
                        <p className="sidebar-navigation__label">
                            {group.label}
                        </p>

                        <div className="sidebar-navigation__links">
                            {group.items.map((item) => (
                                <NavLink
                                    key={item.path}
                                    to={item.path}
                                    className={({ isActive }) =>
                                        [
                                            "sidebar-navigation__link",
                                            isActive
                                                ? "sidebar-navigation__link--active"
                                                : "",
                                        ]
                                            .filter(Boolean)
                                            .join(" ")
                                    }
                                >
                                    {({ isActive }) => (
                                        <>
                                            <span
                                                className={[
                                                    "sidebar-navigation__dot",
                                                    isActive
                                                        ? "sidebar-navigation__dot--active"
                                                        : "",
                                                ]
                                                    .filter(Boolean)
                                                    .join(" ")}
                                            />

                                            <span>{item.title}</span>
                                        </>
                                    )}
                                </NavLink>
                            ))}
                        </div>
                    </section>
                ))}
            </nav>

            {data && (
                <section className="sidebar-capture">
                    <p className="sidebar-capture__label">
                        CURRENT CAPTURE
                    </p>

                    <p className="sidebar-capture__filename">
                        {data.filename}
                    </p>

                    <p className="sidebar-capture__packets">
                        {formatCount(
                            data.capture_summary.total_packets,
                            "analyzed packet"
                        )}
                    </p>

                    <p className="sidebar-capture__details">
                        {formatDuration(
                            data.capture_summary.capture_duration
                        )}
                        <span>·</span>
                        {formatCount(
                            data.capture_summary.unique_endpoints,
                            "endpoint"
                        )}
                    </p>
                </section>
            )}
        </aside>
    );
}