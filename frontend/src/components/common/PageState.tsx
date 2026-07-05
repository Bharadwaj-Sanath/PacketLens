import type { ReactNode } from "react";

import { UploadCloud } from "lucide-react";

import { useAnalysis } from "../../hooks/useAnalysis";

type PageStateProps = {
    title: string;
    children: ReactNode;
};

export default function PageState({ title, children }: PageStateProps) {
    const { notice } = useAnalysis();

    return (
        <div className="pl-panel mx-auto max-w-3xl p-10 text-center">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-[14px] bg-[rgba(34,211,238,0.12)] text-[var(--accent-2)]">
                <UploadCloud size={22} />
            </div>

            <h2 className="mt-5 text-xl font-semibold text-[var(--text)]">
                {notice ? "Capture unavailable" : title}
            </h2>

            <p className="mx-auto mt-3 max-w-2xl leading-7 text-[var(--secondary)]">
                {notice ?? children}
            </p>
        </div>
    );
}
