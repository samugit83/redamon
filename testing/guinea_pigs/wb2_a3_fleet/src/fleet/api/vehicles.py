from fastapi import APIRouter, Depends, HTTPException

from ..core.security import current_claims
from ..store import VEHICLES

router = APIRouter(prefix="/api/v1/vehicles", tags=["vehicles"])


@router.get("")
def list_vehicles(claims: dict = Depends(current_claims)):
    return VEHICLES


@router.get("/{vehicle_id}")
def vehicle(vehicle_id: str, claims: dict = Depends(current_claims)):
    for v in VEHICLES:
        if v["id"] == vehicle_id:
            return v
    raise HTTPException(404, "not found")


@router.get("/me/profile")
def me(claims: dict = Depends(current_claims)):
    return {"username": claims["sub"], "role": claims["role"]}
