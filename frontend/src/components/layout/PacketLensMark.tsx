export default function PacketLensMark() {
    return (
        <svg
            viewBox="0 0 40 40"
            role="img"
            aria-label="PacketLens"
            className="packetlens-mark"
        >
            <defs>
                <linearGradient
                    id="packetlens-mark-accent"
                    x1="9"
                    y1="8"
                    x2="31"
                    y2="31"
                    gradientUnits="userSpaceOnUse"
                >
                    <stop offset="0" stopColor="#a879e8" />
                    <stop offset="0.55" stopColor="#7487d9" />
                    <stop offset="1" stopColor="#45bfd0" />
                </linearGradient>
            </defs>

            <rect
                x="1.25"
                y="1.25"
                width="37.5"
                height="37.5"
                rx="10"
                fill="#0d1322"
                stroke="#3b4965"
                strokeWidth="1.5"
            />

            <path
                d="M10.5 29.5V10.5h9.2c5.7 0 9.3 3 9.3 7.7 0 4.8-3.6 7.8-9.3 7.8h-5.2"
                fill="none"
                stroke="url(#packetlens-mark-accent)"
                strokeWidth="3.4"
                strokeLinecap="round"
                strokeLinejoin="round"
            />
            <path
                d="M10.5 29.5h17"
                fill="none"
                stroke="#45bfd0"
                strokeWidth="2.4"
                strokeLinecap="round"
            />

            <path
                d="M15.4 19.8 19.8 15.7 24.1 18.1"
                fill="none"
                stroke="#c7d4e8"
                strokeWidth="1.15"
                strokeLinecap="round"
                strokeLinejoin="round"
                opacity="0.75"
            />
            <circle cx="15.4" cy="19.8" r="1.55" fill="#a879e8" />
            <circle cx="19.8" cy="15.7" r="1.55" fill="#8291df" />
            <circle cx="24.1" cy="18.1" r="1.55" fill="#45bfd0" />
        </svg>
    );
}
