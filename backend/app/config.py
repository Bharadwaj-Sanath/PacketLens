import os
from urllib.parse import urlsplit

# ----------------------------------------------
# Upload limits
# ----------------------------------------------
DEFAULT_MAX_UPLOAD_MB = 50
UPLOAD_SIZE_ENV_VAR = "PACKETLENS_MAX_UPLOAD_MB"


def _read_positive_int(env_var: str, default: int) -> int:
    raw_value = os.getenv(env_var)

    if raw_value is None:
        return default

    try:
        value = int(raw_value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"{env_var} must be a positive integer; got {raw_value!r}."
        ) from exc

    if value <= 0:
        raise ValueError(
            f"{env_var} must be greater than zero; got {raw_value!r}."
        )

    return value


MAX_UPLOAD_SIZE_MB = _read_positive_int(
    UPLOAD_SIZE_ENV_VAR,
    DEFAULT_MAX_UPLOAD_MB,
)
MAX_UPLOAD_SIZE_BYTES = MAX_UPLOAD_SIZE_MB * 1024 * 1024

# Multipart requests contain a small amount of form metadata in addition to
# the uploaded file. The request-level limit rejects obviously oversized
# requests before FastAPI parses the multipart body; the streamed file limit
# remains the authoritative per-file limit.
UPLOAD_REQUEST_OVERHEAD_BYTES = 256 * 1024
MAX_UPLOAD_REQUEST_SIZE_BYTES = (
    MAX_UPLOAD_SIZE_BYTES + UPLOAD_REQUEST_OVERHEAD_BYTES
)

# ----------------------------------------------
# Capture processing limits
# ----------------------------------------------
DEFAULT_MAX_CAPTURE_FRAMES = 25_000
MAX_CAPTURE_FRAMES = _read_positive_int(
    "PACKETLENS_MAX_CAPTURE_FRAMES",
    DEFAULT_MAX_CAPTURE_FRAMES,
)

DEFAULT_MAX_PARSE_SECONDS = 15
MAX_PARSE_SECONDS = _read_positive_int(
    "PACKETLENS_MAX_PARSE_SECONDS",
    DEFAULT_MAX_PARSE_SECONDS,
)

DEFAULT_MAX_CONCURRENT_ANALYSES = 1
MAX_CONCURRENT_ANALYSES = _read_positive_int(
    "PACKETLENS_MAX_CONCURRENT_ANALYSES",
    DEFAULT_MAX_CONCURRENT_ANALYSES,
)

# ----------------------------------------------
# Temporary capture result storage
# ----------------------------------------------
DEFAULT_CAPTURE_TTL_SECONDS = 30 * 60
CAPTURE_TTL_SECONDS = _read_positive_int(
    "PACKETLENS_CAPTURE_TTL_SECONDS",
    DEFAULT_CAPTURE_TTL_SECONDS,
)

DEFAULT_MAX_STORED_CAPTURES = 5
MAX_STORED_CAPTURES = _read_positive_int(
    "PACKETLENS_MAX_STORED_CAPTURES",
    DEFAULT_MAX_STORED_CAPTURES,
)

# ----------------------------------------------
# CORS
# ----------------------------------------------
_DEFAULT_CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
]


def _normalize_cors_origin(raw_origin: str) -> str:
    origin = raw_origin.strip().rstrip("/")

    if origin == "*":
        return origin

    # Render service references expose hostnames without a scheme. Production
    # hostnames are HTTPS, while local development should provide an explicit
    # http:// origin in PACKETLENS_CORS_ORIGINS.
    candidate = origin if "://" in origin else f"https://{origin}"
    parsed = urlsplit(candidate)

    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            "PACKETLENS_CORS_ORIGINS entries must be HTTP(S) origins "
            "without paths, queries, fragments, or credentials; "
            f"got {raw_origin!r}."
        )

    return f"{parsed.scheme}://{parsed.netloc}"


def _read_cors_origins() -> list[str]:
    raw_value = os.getenv("PACKETLENS_CORS_ORIGINS", "")

    if not raw_value.strip():
        return list(_DEFAULT_CORS_ORIGINS)

    origins = [
        _normalize_cors_origin(origin)
        for origin in raw_value.split(",")
        if origin.strip()
    ]

    if not origins:
        raise ValueError(
            "PACKETLENS_CORS_ORIGINS must contain at least one origin."
        )

    if "*" in origins and len(origins) != 1:
        raise ValueError(
            "PACKETLENS_CORS_ORIGINS must use '*' alone, "
            "not alongside explicit origins."
        )

    return list(dict.fromkeys(origins))


CORS_ORIGINS = _read_cors_origins()
