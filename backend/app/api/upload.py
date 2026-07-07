import logging
import re
from pathlib import Path
import tempfile
import time
from threading import BoundedSemaphore

from fastapi import APIRouter, File, HTTPException, UploadFile, status
from starlette.concurrency import run_in_threadpool

from backend.app.analysis.analyzer import analyze_packets
from backend.app.analysis.capture_summary import generate_capture_summary
from backend.app.analysis.conversation_engine import build_conversations
from backend.app.analysis.device_profiler import build_device_profiles
from backend.app.analysis.network_story import generate_network_story
from backend.app.analysis.reconstruction_engine import reconstruct_events
from backend.app.analysis.timeline_engine import build_timeline
from backend.app.config import (
    MAX_CAPTURE_FRAMES,
    MAX_CONCURRENT_ANALYSES,
    MAX_PARSE_SECONDS,
    MAX_UPLOAD_SIZE_BYTES,
    MAX_UPLOAD_SIZE_MB,
)
from backend.app.parser.pcap_parser import (
    CaptureReadError,
    EmptyCaptureError,
    parse_capture,
)
from backend.app.storage.capture_store import CAPTURE_STORE

logger = logging.getLogger("packetlens.upload")

router = APIRouter()

ALLOWED_CAPTURE_EXTENSIONS = {".pcap", ".pcapng"}
UPLOAD_CHUNK_SIZE = 1024 * 1024
MAX_FILENAME_LENGTH = 200

_ANALYSIS_SLOTS = BoundedSemaphore(MAX_CONCURRENT_ANALYSES)

PCAP_MAGIC_BYTES = {
    b"\xa1\xb2\xc3\xd4",
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x4d\x3c\xb2\xa1",
}
PCAPNG_MAGIC_BYTES = {b"\x0a\x0d\x0d\x0a"}
CAPTURE_MAGIC_BY_EXTENSION = {
    ".pcap": PCAP_MAGIC_BYTES,
    ".pcapng": PCAPNG_MAGIC_BYTES,
}


class UploadSizeExceededError(Exception):
    """Raised when an uploaded capture exceeds the configured limit."""


class CaptureHeaderError(Exception):
    """Raised when uploaded bytes do not match the declared capture type."""


class AnalysisCapacityError(Exception):
    """Raised when all configured analysis slots are active."""


_UNSAFE_FILENAME_RE = re.compile(r"[^\w.\-() ]", re.UNICODE)


def _sanitize_filename(raw: str | None) -> str:
    """Return a safe display name for the uploaded file."""
    if not raw:
        return "unnamed.pcap"

    name = raw.replace("\\", "/").rsplit("/", 1)[-1].strip()

    if not name:
        return "unnamed.pcap"

    name = _UNSAFE_FILENAME_RE.sub("_", name)
    name = re.sub(r"[_ ]{2,}", "_", name).strip("_ ")

    return name[:MAX_FILENAME_LENGTH] or "unnamed.pcap"


def _validated_extension(filename: str | None) -> str:
    extension = Path(filename or "").suffix.lower()

    if extension not in ALLOWED_CAPTURE_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type. Upload a .pcap or .pcapng file.",
        )

    return extension


def _validate_capture_header(extension: str, header: bytes) -> None:
    expected_magic = CAPTURE_MAGIC_BY_EXTENSION[extension]

    if header not in expected_magic:
        raise CaptureHeaderError(
            "File contents do not match the selected PCAP or PCAPNG file type."
        )


async def _write_upload_with_limit(
    file: UploadFile,
    temp_file,
    extension: str,
) -> None:
    total_bytes = 0
    header = bytearray()
    header_validated = False

    while chunk := await file.read(UPLOAD_CHUNK_SIZE):
        total_bytes += len(chunk)

        if total_bytes > MAX_UPLOAD_SIZE_BYTES:
            raise UploadSizeExceededError

        if not header_validated:
            bytes_needed = 4 - len(header)
            header.extend(chunk[:bytes_needed])

            if len(header) == 4:
                _validate_capture_header(extension, bytes(header))
                header_validated = True

        temp_file.write(chunk)

    if total_bytes == 0:
        raise EmptyCaptureError("Capture file is empty.")

    if not header_validated:
        raise CaptureHeaderError(
            "File contents do not match the selected PCAP or PCAPNG file type."
        )


def _process_capture(temp_path: Path) -> dict:
    total_started = time.perf_counter()
    parse_result = parse_capture(
        str(temp_path),
        max_frames=MAX_CAPTURE_FRAMES,
        max_seconds=MAX_PARSE_SECONDS,
    )
    packets = parse_result.packets

    analysis_started = time.perf_counter()
    analysis = analyze_packets(packets)
    summary = generate_capture_summary(
        packets,
        total_frames=parse_result.frames_processed,
        unsupported_frames=parse_result.unsupported_frames,
        total_frame_bytes=parse_result.total_wire_bytes,
        capture_duration=parse_result.capture_duration,
    )
    conversations = build_conversations(packets)
    reconstruction = reconstruct_events(packets, conversations)
    devices = build_device_profiles(packets)
    story = generate_network_story(conversations)
    timeline = build_timeline(packets)
    analysis_ms = round(
        (time.perf_counter() - analysis_started) * 1000,
        3,
    )

    frame_breakdown = parse_result.frame_breakdown
    processing = {
        "is_partial": parse_result.is_partial,
        "limit_reason": parse_result.limit_reason,
        "frames_processed": parse_result.frames_processed,
        "analyzed_packets": len(packets),
        "supported_ipv4_packets": frame_breakdown.get("IPv4", 0),
        "supported_ipv6_packets": frame_breakdown.get("IPv6", 0),
        "supported_arp_packets": frame_breakdown.get("ARP", 0),
        "unsupported_frames": parse_result.unsupported_frames,
        "frame_breakdown": frame_breakdown,
        "unsupported_by_link_type": parse_result.unsupported_by_link_type,
        "total_wire_bytes": parse_result.total_wire_bytes,
        "capture_start": parse_result.first_timestamp,
        "capture_end": parse_result.last_timestamp,
        "parse_ms": parse_result.parse_ms,
        "analysis_ms": analysis_ms,
        "processing_ms": round(
            (time.perf_counter() - total_started) * 1000,
            3,
        ),
        "max_frames": MAX_CAPTURE_FRAMES,
        "max_seconds": MAX_PARSE_SECONDS,
    }

    return {
        "analysis": analysis,
        "summary": summary,
        "packet_index": {
            packet.packet_number: packet for packet in packets
        },
        "reconstruction": reconstruction.summary,
        "events": reconstruction.events,
        "event_index": {
            event.event_id: event for event in reconstruction.events
        },
        "devices": devices,
        "conversations": conversations,
        "story": story,
        "timeline": timeline,
        "processing": processing,
    }


@router.post("/upload")
async def upload_pcap(file: UploadFile = File(...)):
    request_started = time.perf_counter()
    temp_path: Path | None = None
    safe_name = _sanitize_filename(file.filename)
    analysis_slot_acquired = False

    try:
        extension = _validated_extension(file.filename)

        if not _ANALYSIS_SLOTS.acquire(blocking=False):
            raise AnalysisCapacityError

        analysis_slot_acquired = True

        upload_started = time.perf_counter()
        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=extension,
        ) as temp_file:
            temp_path = Path(temp_file.name)
            await _write_upload_with_limit(file, temp_file, extension)
        upload_ms = round(
            (time.perf_counter() - upload_started) * 1000,
            3,
        )

        result = await run_in_threadpool(_process_capture, temp_path)
        result["processing"]["upload_ms"] = upload_ms
        result["processing"]["total_ms"] = round(
            (time.perf_counter() - request_started) * 1000,
            3,
        )
        capture_id = CAPTURE_STORE.create(result)

        return {
            "capture_id": capture_id,
            "filename": safe_name,
            "analysis": result["analysis"],
            "capture_summary": result["summary"],
            "reconstruction": result["reconstruction"].model_dump(),
            "events": [
                event.model_dump() for event in result["events"][:10]
            ],
            "devices": [d.model_dump() for d in result["devices"][:10]],
            "conversations": [
                c.model_dump() for c in result["conversations"][:10]
            ],
            "story": [s.model_dump() for s in result["story"][:5]],
            "timeline": [
                event.model_dump() for event in result["timeline"][:12]
            ],
            "processing": result["processing"],
        }
    except UploadSizeExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=(
                f"Capture exceeds the {MAX_UPLOAD_SIZE_MB} MB "
                "upload limit."
            ),
        ) from exc
    except CaptureHeaderError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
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
    except AnalysisCapacityError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Capture analysis capacity is currently full. "
                "Try again shortly."
            ),
            headers={"Retry-After": "1"},
        ) from exc
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Capture processing failed for %s", safe_name)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=(
                "Capture processing failed due to an internal "
                "parser error."
            ),
        ) from exc
    finally:
        if analysis_slot_acquired:
            _ANALYSIS_SLOTS.release()

        try:
            await file.close()
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)


def _get_capture_or_404(capture_id: str) -> dict:
    capture = CAPTURE_STORE.get(capture_id)

    if capture is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Capture not found or expired.",
        )

    return capture


@router.get("/captures/{capture_id}/devices")
def get_devices(capture_id: str):
    capture = _get_capture_or_404(capture_id)
    return [device.model_dump() for device in capture["devices"]]


@router.get("/captures/{capture_id}/conversations")
def get_conversations(capture_id: str):
    capture = _get_capture_or_404(capture_id)
    return [
        conversation.model_dump()
        for conversation in capture["conversations"]
    ]


@router.get("/captures/{capture_id}/story")
def get_story(capture_id: str):
    capture = _get_capture_or_404(capture_id)
    return [story.model_dump() for story in capture["story"]]


@router.get("/captures/{capture_id}/timeline")
def get_timeline(capture_id: str):
    capture = _get_capture_or_404(capture_id)
    return [event.model_dump() for event in capture["timeline"]]


@router.get("/captures/{capture_id}/reconstruction")
def get_reconstruction_summary(capture_id: str):
    capture = _get_capture_or_404(capture_id)
    return capture["reconstruction"].model_dump()


@router.get("/captures/{capture_id}/events")
def get_reconstructed_events(capture_id: str):
    capture = _get_capture_or_404(capture_id)
    return [event.model_dump() for event in capture["events"]]


@router.get("/captures/{capture_id}/events/{event_id}")
def get_reconstructed_event(capture_id: str, event_id: str):
    capture = _get_capture_or_404(capture_id)

    event = capture["event_index"].get(event_id)

    if event is not None:
        return event.model_dump()

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="Reconstructed event not found.",
    )


@router.get("/captures/{capture_id}/packets/{packet_number}")
def get_packet_record(capture_id: str, packet_number: int):
    capture = _get_capture_or_404(capture_id)

    packet = capture["packet_index"].get(packet_number)

    if packet is not None:
        return packet.model_dump()

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="Packet record not found.",
    )
