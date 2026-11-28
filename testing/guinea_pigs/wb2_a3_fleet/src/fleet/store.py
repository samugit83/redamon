import os

from .core.security import hash_password

USERS = {
    "dana": {"password": hash_password(os.environ.get("DISPATCHER_PASSWORD", "copper-lantern-58")), "role": "dispatcher"},
    "admin": {"password": hash_password(os.urandom(16).hex()), "role": "admin"},
}

VEHICLES = [
    {"id": "TRK-104", "driver": "M. Rossi", "status": "en route", "lat": 45.46, "lon": 9.19},
    {"id": "TRK-221", "driver": "J. Park", "status": "depot", "lat": 45.07, "lon": 7.69},
    {"id": "VAN-017", "driver": "A. Novak", "status": "maintenance", "lat": 44.49, "lon": 11.34},
]
