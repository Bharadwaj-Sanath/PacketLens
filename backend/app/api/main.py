from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.api.upload import router as upload_router
from backend.app.config import CORS_ORIGINS

# ----------------------------------------------
# Application
# ----------------------------------------------
app = FastAPI(
    title="PacketLens API",
    version="0.1.0",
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
        "version": "0.1.0",
    }
