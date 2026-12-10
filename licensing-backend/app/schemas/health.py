from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Minimal Stage 2A health check payload."""

    status: str
    app: str
    environment: str
