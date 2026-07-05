import re
import logging
from pathlib import Path
import tempfile

from fastapi import APIRouter, File, HTTPException, UploadFile, status

from backend.app.analysis.analyzer import analyze_packets
from backend.app.analysis.capture_summary import generate_capture_summary
from backend.app.analysis.conversation_engine import build_conversations
from backend.app.analysis.device_profiler import build_device_profiles
from backend.app.analysis.network_story import generate_network_story
from backend.app.analysis.timeline_engine import build_timeline
from backend.app.config import MAX_UPLOAD_SIZE_BYTES, MAX_UPLOAD_SIZE_MB
from backend.app.parser.pcap_parser import (
    CaptureReadError,
    EmptyCaptureError,
    parse_pcap,
)

logger = logging.getLogger("packetlens.upload")

router = APIRouter()

ALLOWED_CAPTURE_EXTENSIONS = {".pcap", ".pcapng"}
UPLOAD_CHUNK_SIZE = 1024 * 1024

# Maximum length for the sanitized filename in the response.
MAX_FILENAME_LENGTH = 200


class UploadSizeExceededError(Exception):
    """Raised when an uploaded capture exceeds the configured limit."""


# ──────────────────────────────────────────────
# In-memory capture storage (single-worker only)
# ──────────────────────────────────────────────
# NOTE: This is intentionally process-local. In a multi-worker deployment
# (e.g. `uvicorn --workers 4`), each worker keeps its own copy. A shared
# backend store (Redis, SQLite) would replace this for production scaling.

CURRENT_CAPTURE: dict = {
    "packets": None,
    "analysis": None,
    "summary": None,
    "devices": None,
    "conversations": None,
    "story": None,
    "timeline": None,
}


# ──────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────

_UNSAFE_FILENAME_RE = re.compile(r"[^\w.\-() ]", re.UNICODE)


def _sanitize_filename(raw: str | None) -> str:
    """Return a safe display name for the uploaded file.

    Strips path separators, collapses whitespace, removes non-printable
    characters, and truncates to *MAX_FILENAME_LENGTH* characters.
    """
    if not raw:
        return "unnamed.pcap"

    # Take only the final path component (handles Windows and Unix separators).
    name = raw.replace("\\", "/").rsplit("/", 1)[-1].strip()

    if not name:
        return "unnamed.pcap"

    # Remove characters that are not word chars, dots, hyphens, parens, or spaces.
    name = _UNSAFE_FILENAME_RE.sub("_", name)

    # Collapse runs of underscores/spaces.
    name = re.sub(r"[_ ]{2,}", "_", name).strip("_ ")

    if not name:
        return "unnamed.pcap"

    return name[:MAX_FILENAME_LENGTH]


def _validated_extension(filename: str | None) -> str:
    extension = Path(filename or "").suffix.lower()

    if extension not in ALLOWED_CAPTURE_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type. Upload a .pcap or .pcapng file.",
        )

    return extension


async def _write_upload_with_limit(
    file: UploadFile,
    temp_file,
) -> None:
    total_bytes = 0

    while chunk := await file.read(UPLOAD_CHUNK_SIZE):
        total_bytes += len(chunk)

        if total_bytes > MAX_UPLOAD_SIZE_BYTES:
            raise UploadSizeExceededError

        temp_file.write(chunk)


# ──────────────────────────────────────────────
# Endpoints
# ──────────────────────────────────────────────

@router.post("/upload")
async def upload_pcap(file: UploadFile = File(...)):
    temp_path: Path | None = None

    try:
        extension = _validated_extension(file.filename)
        safe_name = _sanitize_filename(file.filename)
        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=extension,
        ) as temp_file:
            temp_path = Path(temp_file.name)
            await _write_upload_with_limit(file, temp_file)

        try:
            packets = parse_pcap(str(temp_path))
        except EmptyCaptureError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
        except CaptureReadError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
        except Exception as exc:
            logger.exception("Parser error for %s", safe_name)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=(
                    "Capture processing failed due to an internal "
                    "parser error."
                ),
            ) from exc

        analysis = analyze_packets(packets)
        summary = generate_capture_summary(packets)
        conversations = build_conversations(packets)
        devices = build_device_profiles(packets)
        story = generate_network_story(conversations)
        timeline = build_timeline(packets)

        CURRENT_CAPTURE["packets"] = packets
        CURRENT_CAPTURE["analysis"] = analysis
        CURRENT_CAPTURE["summary"] = summary
        CURRENT_CAPTURE["devices"] = devices
        CURRENT_CAPTURE["conversations"] = conversations
        CURRENT_CAPTURE["story"] = story
        CURRENT_CAPTURE["timeline"] = timeline

        return {
            "filename": safe_name,
            "analysis": analysis,
            "capture_summary": summary,
            "devices": [d.model_dump() for d in devices[:10]],
            "conversations": [
                c.model_dump() for c in conversations[:10]
            ],
            "story": [s.model_dump() for s in story[:5]],
            "timeline": [
                event.model_dump() for event in timeline[:12]
            ],
        }

    except UploadSizeExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=(
                f"Capture exceeds the {MAX_UPLOAD_SIZE_MB} MB "
                "upload limit."
            ),
        ) from exc

    finally:
        try:
            await file.close()
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)


@router.get("/devices")
def get_devices():
    if CURRENT_CAPTURE["devices"] is None:
        return []

    return [device.model_dump() for device in CURRENT_CAPTURE["devices"]]


@router.get("/conversations")
def get_conversations():
    if CURRENT_CAPTURE["conversations"] is None:
        return []

    return [
        conversation.model_dump()
        for conversation in CURRENT_CAPTURE["conversations"]
    ]


@router.get("/story")
def get_story():
    if CURRENT_CAPTURE["story"] is None:
        return []

    return [story.model_dump() for story in CURRENT_CAPTURE["story"]]


@router.get("/timeline")
def get_timeline():
    if CURRENT_CAPTURE["timeline"] is None:
        return []

    return [event.model_dump() for event in CURRENT_CAPTURE["timeline"]]
