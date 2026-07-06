"""Validate PacketLens' minimum readable typography scale.

Run from the repository root:
    python scripts/e3_typography_audit.py
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
STYLE_ROOT = REPO_ROOT / "frontend" / "src"
MINIMUM_PIXEL_SIZE = 11.0

PIXEL_FONT_SIZE = re.compile(r"font-size\s*:\s*(\d+(?:\.\d+)?)px\s*;")

REQUIRED_RULES = {
    "index.css": {
        ".sidebar-navigation__link": "14px",
        ".overview-summary__description": "14px",
        ".overview-finding__detail": "13px",
        ".devices-page__description": "15px",
        ".connection-row__explanation": "14px",
    },
    "pages/TimelinePage.css": {
        ".timeline-page__description": "15px",
        ".timeline-event__heading p": "14px",
        ".timeline-event__description": "14px",
    },
    "pages/StoryPage.css": {
        ".story-page__description": "15px",
        ".story-section__content": "14px",
    },
    "pages/ReportsPage.css": {
        ".report-page__description": "15px",
        ".report-section__content": "14px",
    },
    "components/reconstruction/Reconstruction.css": {
        ".reconstruction-event-card__summary": "14px",
        ".event-evidence__summary": "15px",
    },
}


def rule_font_size(css: str, selector: str) -> str | None:
    pattern = re.compile(
        re.escape(selector)
        + r"[^\{]*\{[^\{\}]*?font-size\s*:\s*([^;]+);",
        re.DOTALL,
    )
    match = pattern.search(css)
    return match.group(1).strip() if match else None


def main() -> int:
    failures: list[str] = []
    css_files = sorted(STYLE_ROOT.rglob("*.css"))

    for css_file in css_files:
        css = css_file.read_text(encoding="utf-8")
        for match in PIXEL_FONT_SIZE.finditer(css):
            size = float(match.group(1))
            if size >= MINIMUM_PIXEL_SIZE:
                continue

            line = css.count("\n", 0, match.start()) + 1
            failures.append(
                f"{css_file.relative_to(REPO_ROOT)}:{line} uses {size:g}px; "
                f"minimum is {MINIMUM_PIXEL_SIZE:g}px"
            )

    for relative_path, rules in REQUIRED_RULES.items():
        css_file = STYLE_ROOT / relative_path
        css = css_file.read_text(encoding="utf-8")

        for selector, expected in rules.items():
            actual = rule_font_size(css, selector)
            if actual != expected:
                failures.append(
                    f"{css_file.relative_to(REPO_ROOT)}: {selector} expected "
                    f"font-size {expected}, found {actual or 'no matching rule'}"
                )

    if failures:
        print("E3 typography audit failed:")
        for failure in failures:
            print(f"- {failure}")
        return 1

    print(
        f"E3 typography audit passed: {len(css_files)} stylesheets checked; "
        f"no pixel font size is below {MINIMUM_PIXEL_SIZE:g}px."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
