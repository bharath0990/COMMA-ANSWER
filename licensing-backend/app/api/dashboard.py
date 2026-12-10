"""Same-origin Administrator Dashboard HTML/CSS/JS router (Stage 4)."""

from pathlib import Path

from fastapi import APIRouter, HTTPException, status
from fastapi.responses import FileResponse

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

router = APIRouter(tags=["dashboard"])


@router.get("/admin", include_in_schema=False)
@router.get("/admin/", include_in_schema=False)
async def admin_dashboard_index() -> FileResponse:
    """Serve the Administrator Dashboard SPA shell."""
    return FileResponse(WEB_DIR / "index.html", media_type="text/html")


@router.get("/admin/assets/{asset_name}", include_in_schema=False)
async def admin_dashboard_asset(asset_name: str) -> FileResponse:
    """Serve static CSS/JS assets safely without directory traversal."""
    allowed = {
        "styles.css": "text/css",
        "app.js": "application/javascript",
    }
    media_type = allowed.get(asset_name)
    if media_type is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")
    return FileResponse(WEB_DIR / asset_name, media_type=media_type)
