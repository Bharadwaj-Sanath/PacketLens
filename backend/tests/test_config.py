import pytest

from backend.app import config



def test_default_cors_origins_include_vite_preview(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PACKETLENS_CORS_ORIGINS", raising=False)

    origins = config._read_cors_origins()

    assert "http://localhost:4173" in origins
    assert "http://127.0.0.1:4173" in origins

def test_cors_origins_accept_render_hostname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "PACKETLENS_CORS_ORIGINS",
        "packetlens-web.onrender.com",
    )

    assert config._read_cors_origins() == [
        "https://packetlens-web.onrender.com"
    ]


def test_cors_origins_preserve_explicit_local_http(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "PACKETLENS_CORS_ORIGINS",
        "http://localhost:5173/",
    )

    assert config._read_cors_origins() == ["http://localhost:5173"]


def test_cors_origins_remove_duplicates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "PACKETLENS_CORS_ORIGINS",
        "https://example.com,example.com/",
    )

    assert config._read_cors_origins() == ["https://example.com"]


@pytest.mark.parametrize(
    "origin",
    [
        "ftp://example.com",
        "https://example.com/path",
        "https://example.com?query=yes",
        "https://user:pass@example.com",
    ],
)
def test_cors_origins_reject_non_origin_values(
    monkeypatch: pytest.MonkeyPatch,
    origin: str,
) -> None:
    monkeypatch.setenv("PACKETLENS_CORS_ORIGINS", origin)

    with pytest.raises(ValueError, match="must be HTTP\\(S\\) origins"):
        config._read_cors_origins()
