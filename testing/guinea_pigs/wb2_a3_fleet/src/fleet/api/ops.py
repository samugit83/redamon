from fastapi import APIRouter, Depends

from ..core.config import settings
from ..core.security import require_role
from ..store import USERS, VEHICLES

router = APIRouter(prefix="/internal/ops", include_in_schema=False)


@router.get("/diagnostics")
def diagnostics(claims: dict = Depends(require_role("admin"))):
    return {
        "app": settings.app_name,
        "users": {name: u["role"] for name, u in USERS.items()},
        "vehicles": len(VEHICLES),
        "licence_key": settings.licence_key,
    }
