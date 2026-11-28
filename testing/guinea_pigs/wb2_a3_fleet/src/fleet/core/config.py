import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    app_name: str = "Fleet Tracker"
    jwt_secret: str = os.environ.get("FLEET_JWT_SECRET", "6f1d2c9ab37e48d5a0c4e19b72f8d3e6")
    jwt_algorithm: str = "HS256"
    token_ttl_minutes: int = 60
    licence_key: str = field(default_factory=lambda: os.environ.get("FLAG", "WB2{unset}"))


settings = Settings()
