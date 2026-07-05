import { NavLink } from "react-router-dom";

import { navigationGroups } from "./navigation";

const navigation = navigationGroups.flatMap((group) => group.items);

export default function MobileNav() {
    return (
        <nav className="border-t border-[var(--border)] bg-[rgba(5,5,10,0.86)] px-2 py-2 backdrop-blur-xl md:hidden">
            <div className="grid grid-cols-6 gap-1">
                {navigation.map((item) => {
                    const Icon = item.icon;

                    return (
                        <NavLink
                            key={item.path}
                            to={item.path}
                            className={({ isActive }) =>
                                `flex min-h-[54px] flex-col items-center justify-center gap-1 rounded-xl px-1 py-2 text-[10px] transition ${
                                    isActive
                                        ? "bg-[rgba(34,211,238,0.12)] text-[var(--text)] shadow-[inset_0_0_0_1px_rgba(34,211,238,0.18)]"
                                        : "text-[var(--muted)] hover:bg-white/[0.04]"
                                }`
                            }
                        >
                            {({ isActive }) => (
                                <>
                                    <span className="relative">
                                        <Icon size={16} />
                                        {isActive && (
                                            <span className="absolute -right-1 -top-1 h-1.5 w-1.5 rounded-full bg-[var(--accent-2)]" />
                                        )}
                                    </span>
                                    <span className="w-full truncate text-center leading-tight">{item.title}</span>
                                </>
                            )}
                        </NavLink>
                    );
                })}
            </div>
        </nav>
    );
}
