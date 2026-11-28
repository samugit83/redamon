from fastapi import FastAPI

from .api import auth, ops, vehicles
from .core.config import settings

app = FastAPI(title=settings.app_name, version="2.1.0")
app.include_router(auth.router)
app.include_router(vehicles.router)
app.include_router(ops.router)


@app.get("/healthz", include_in_schema=False)
def healthz():
    return "ok"


@app.get("/")
def root():
    return {"service": settings.app_name, "docs": "/docs"}
