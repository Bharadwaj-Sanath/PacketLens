from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import JSONResponse

from backend.app.api.upload import router as upload_router
from backend.app.config import (
    CORS_ORIGINS,
    MAX_UPLOAD_REQUEST_SIZE_BYTES,
    MAX_UPLOAD_SIZE_MB,
)

# ----------------------------------------------
# Application
# ----------------------------------------------
APP_VERSION = "0.2.0"

app = FastAPI(
    title="PacketLens API",
    version=APP_VERSION,
)

app.add_middleware(
    GZipMiddleware,
    minimum_size=1024,
)

# ----------------------------------------------
# CORS
# ----------------------------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


# ----------------------------------------------
# Early upload admission control
# ----------------------------------------------
class UploadRequestSizeMiddleware(BaseHTTPMiddleware):
    """Reject clearly oversized upload requests before multipart parsing.

    Requests without Content-Length are still protected by the streamed
    per-file byte limit in the upload endpoint.
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        if request.method == "POST" and request.url.path == "/upload":
            raw_length = request.headers.get("content-length")

            if raw_length is not None:
                try:
                    content_length = int(raw_length)
                except ValueError:
                    return JSONResponse(
                        status_code=400,
                        content={"detail": "Invalid Content-Length header."},
                    )

                if content_length < 0:
                    return JSONResponse(
                        status_code=400,
                        content={"detail": "Invalid Content-Length header."},
                    )

                if content_length > MAX_UPLOAD_REQUEST_SIZE_BYTES:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "detail": (
                                f"Capture exceeds the {MAX_UPLOAD_SIZE_MB} MB "
                                "upload limit."
                            )
                        },
                    )

        return await call_next(request)


app.add_middleware(UploadRequestSizeMiddleware)

# ----------------------------------------------
# API response headers
# ----------------------------------------------
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Adds baseline headers to API responses.

    Frontend security headers must still be configured at the frontend
    hosting layer or reverse proxy during deployment.
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()"
        )
        return response


app.add_middleware(SecurityHeadersMiddleware)

# ----------------------------------------------
# Routes
# ----------------------------------------------
app.include_router(upload_router)


@app.get("/")
def root():
    return {
        "application": "PacketLens",
        "status": "running",
        "version": APP_VERSION,
    }


@app.get("/healthz", include_in_schema=False)
def healthcheck():
    return {"status": "ok"}
