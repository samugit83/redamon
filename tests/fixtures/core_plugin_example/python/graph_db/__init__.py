"""One read, scoped to the project like every query of the core."""


class ExampleMixin:
    def count_example_nodes(self, user_id: str, project_id: str) -> int:
        with self.driver.session() as session:
            row = session.run(
                "MATCH (d:Domain {user_id: $user_id, project_id: $project_id}) RETURN count(d) AS found",
                user_id=user_id, project_id=project_id,
            ).single()
        return row["found"] if row else 0


def register(hooks) -> None:
    hooks.add_mixin(ExampleMixin)
