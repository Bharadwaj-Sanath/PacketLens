export default function PacketLensMark() {
    return (
        <svg
            viewBox="0 0 36 36"
            role="img"
            aria-label="PacketLens"
            className="packetlens-mark"
        >
            <defs>
                <linearGradient
                    id="packetlens-mark-gradient"
                    x1="9"
                    y1="7"
                    x2="28"
                    y2="30"
                    gradientUnits="userSpaceOnUse"
                >
                    <stop offset="0" stopColor="#b768ff" />
                    <stop offset="0.55" stopColor="#7380ff" />
                    <stop offset="1" stopColor="#2ed9e8" />
                </linearGradient>
            </defs>

            <rect
                x="1"
                y="1"
                width="34"
                height="34"
                rx="10"
                fill="#111327"
                stroke="#665c93"
                strokeWidth="1.5"
            />

            <path
                d="M10.5 28V8.8h8.1c5.1 0 8.2 2.5 8.2 6.6 0 4.2-3.1 6.7-8.2 6.7h-8.1M10.5 28h16"
                fill="none"
                stroke="url(#packetlens-mark-gradient)"
                strokeWidth="4.1"
                strokeLinecap="round"
                strokeLinejoin="round"
            />
        </svg>
    );
}
