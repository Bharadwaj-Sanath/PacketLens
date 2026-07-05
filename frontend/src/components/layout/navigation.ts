import {
    BookOpen,
    Clock3,
    FileText,
    Home,
    Link2,
    Monitor,
} from "lucide-react";

export const navigationGroups = [
    {
        label: "START",
        items: [{ title: "Overview", path: "/dashboard", icon: Home }],
    },
    {
        label: "INVESTIGATE",
        items: [
            { title: "Devices", path: "/devices", icon: Monitor },
            { title: "Connections", path: "/connections", icon: Link2 },
            { title: "Timeline", path: "/timeline", icon: Clock3 },
        ],
    },
    {
        label: "EXPLAIN",
        items: [
            { title: "Network Story", path: "/story", icon: BookOpen },
            { title: "Report", path: "/report", icon: FileText },
        ],
    },
];

