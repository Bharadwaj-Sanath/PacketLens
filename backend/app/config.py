import os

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

# ----------------------------------------------
# CORS
# ----------------------------------------------
_DEFAULT_CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
]


def _read_cors_origins() -> list[str]:
    raw_value = os.getenv("PACKETLENS_CORS_ORIGINS", "")

    if not raw_value.strip():
        return list(_DEFAULT_CORS_ORIGINS)

    origins = [
        origin.strip()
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

    return origins


CORS_ORIGINS = _read_cors_origins()
