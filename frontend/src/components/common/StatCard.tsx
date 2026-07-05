type StatCardProps = {
    title: string;
    value: string | number;
    subtitle?: string;
};

export default function StatCard({ title, value, subtitle }: StatCardProps) {
    return (
        <div className="min-w-0 py-1">
            <p className="text-[10px] font-medium tracking-[0.035em] text-[var(--muted)]">
                {title}
            </p>
            <p className="mt-2 truncate text-[24px] font-semibold leading-none text-[var(--text)]">
                {value}
            </p>
            {subtitle && (
                <p className="mt-1 truncate text-xs text-[var(--muted)]">
                    {subtitle}
                </p>
            )}
        </div>
    );
}
