"""One read and one write, scoped to the project like every query of the core."""
from core_hooks.graph import GraphHooks


class ExampleMixin:
    def count_example_nodes(self, user_id: str, project_id: str) -> int:
        with self.driver.session() as session:
            row = session.run(
                "MATCH (d:Domain {user_id: $user_id, project_id: $project_id}) RETURN count(d) AS found",
                user_id=user_id, project_id=project_id,
            ).single()
        return row["found"] if row else 0

    def update_graph_from_example_core_plugin_note(self, recon_data: dict, user_id: str, project_id: str) -> dict:
        """A note, and an informational finding that shows how the next scan takes away what it no longer sees."""
        text = (recon_data.get("example_core_plugin_note") or {}).get("text")
        if not text:
            return {"notes": 0}
        with self.driver.session() as session:
            session.run(
                """
                MERGE (n:ExampleNote {id: 'example-note', user_id: $user_id, project_id: $project_id})
                SET n.text = $text, n.updated_at = datetime()
                MERGE (v:Vulnerability {id: 'example-core-plugin-note', user_id: $user_id, project_id: $project_id})
                ON CREATE SET v.source = 'example_core_plugin'
                SET v.name = 'Example plugin note', v.description = $text, v.severity = 'info', v.updated_at = datetime()
                MERGE (n)-[:DESCRIBES]->(v)
                """,
                text=text, user_id=user_id, project_id=project_id,
            ).consume()
        return {"notes": 1}


def register(hooks: GraphHooks) -> None:
    hooks.add_mixin(ExampleMixin)
