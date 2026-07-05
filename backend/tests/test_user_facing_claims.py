from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_SOURCE = PROJECT_ROOT / "frontend" / "src"

FORBIDDEN_UNSUPPORTED_CLAIMS = {
    "Long-lived encrypted sessions",
    "Encrypted web traffic with sustained transfer volume",
    "High encrypted traffic",
    "reconstructed communication sessions",
    "Primary to secondary",
    "Secondary response",
    "generated most of the capture",
    "One flow was unusually large",
    "Dominant protocol",
    "observed protocols.",
    "Main device dominates traffic",
}


def test_frontend_avoids_unproven_capture_claims() -> None:
    source_text = "\n".join(
        path.read_text(encoding="utf-8")
        for path in FRONTEND_SOURCE.rglob("*")
        if path.suffix in {".ts", ".tsx"}
    )

    for claim in FORBIDDEN_UNSUPPORTED_CLAIMS:
        assert claim.casefold() not in source_text.casefold(), claim
