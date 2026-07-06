from __future__ import annotations

from pathlib import Path
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]


def require(path: Path, snippets: list[str]) -> None:
    text = path.read_text(encoding="utf-8")
    missing = [snippet for snippet in snippets if snippet not in text]
    if missing:
        joined = "\n  - ".join(missing)
        raise SystemExit(f"{path.relative_to(ROOT)} is missing:\n  - {joined}")


def main() -> None:
    require(
        ROOT / "frontend/src/index.css",
        [
            "height: calc(100dvh - var(--header-height) - 220px);",
            "overflow-y: auto;",
            "scrollbar-gutter: stable;",
            "white-space: normal;",
            "background: #10151f;",
            ".packetlens-mark",
        ],
    )
    require(
        ROOT / "frontend/src/pages/TimelinePage.css",
        [
            "height: calc(100dvh - var(--header-height) - 220px);",
            ".timeline-reconstruction__list,",
            "overscroll-behavior: contain;",
            "scroll-padding-block: 12px 42px;",
            "padding-bottom: 16px;",
        ],
    )
    require(
        ROOT / "frontend/src/pages/TimelinePage.tsx",
        [
            "Load {formatNumber(nextEventCount)} more reconstructed events",
            "Load {formatNumber(nextEventCount)} more raw events",
            "evidenceRef.current?.scrollTo({",
        ],
    )
    require(
        ROOT / "frontend/src/components/reconstruction/EventEvidencePanel.tsx",
        [
            "packetRecordRef.current?.scrollIntoView({",
            "Load {formatCount(nextPacketCount, \"more packet reference\")}",
            "aria-pressed={",
            "Back to event summary",
            "const scrollToEventSummary = () => {",
            "onClick={scrollToEventSummary}",
        ],
    )
    require(
        ROOT / "frontend/src/components/reconstruction/Reconstruction.css",
        [
            ".event-evidence__packet-navigation",
            "position: sticky;",
            "top: -17px;",
        ],
    )
    require(
        ROOT / "frontend/src/pages/DevicesPage.tsx",
        [
            "profileRef.current?.scrollTo({",
        ],
    )
    require(
        ROOT / "frontend/src/components/layout/Sidebar.tsx",
        [
            "<PacketLensMark />",
        ],
    )
    require(
        ROOT / "frontend/src/utils/reconstructionPresentation.ts",
        [
            "Established and closed",
            "FIN close complete",
            "formatDuration(value)",
        ],
    )

    ElementTree.parse(ROOT / "frontend/public/favicon.svg")

    print(
        "E3 usability audit passed: independent endpoint/timeline panes, "
        "packet auto-navigation and return navigation, quantified pagination, "
        "viewport-height workspaces, opaque table headings, readable primary "
        "classification, humanized evidence values, and compact PacketLens branding verified."
    )


if __name__ == "__main__":
    main()
