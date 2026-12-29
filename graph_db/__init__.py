try:
    from core_hooks._runtime.edition import use_edition
except ModuleNotFoundError as e:
    # A scanner image without core_hooks has no Core plugin.
    if (e.name or "").split(".")[0] != "core_hooks":
        raise
else:
    use_edition({"graph_db.schema_catalog": "graph_db/schema_catalog.py"})

from .notifications import quiet_declared_property_warnings
from .neo4j_client import Neo4jClient

quiet_declared_property_warnings()

__all__ = ["Neo4jClient"]
