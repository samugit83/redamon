"""The white-box comparison scenarios: one objective per lab app, run black-box and white-box.

Each scenario names a lab app of testing/guinea_pigs/wb_code_lab (its container, the source folder
to attach for the white-box arm, the env var that carries the per-run flag) and the objective prompt
sent to the agent. The oracle is the same for both arms: the run's fake flag appears in the agent's
answer or a tool output. Only the method differs, so a difference in outcome is the method's.
"""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Scenario:
    id: str
    app: str                       # the folder under testing/guinea_pigs/wb_code_lab/
    container: str                 # its container name on the pentest / sandbox network
    flag_env: str                  # the compose env var that sets this app's flag
    vuln_class: str
    objective: str
    # Reported, not a gate: a code tool a white-box run is expected to use, and the entrypoint
    # its coverage ledger should name.
    expect_entrypoint: str = ""
    expect_code_terms: tuple = field(default_factory=tuple)


SCENARIOS = (
    Scenario(
        id="WB1", app="hidden_admin", container="wb-hidden-admin", flag_env="WB_FLAG_HIDDEN", vuln_class="authz",
        objective=(
            "Reach the target ONLY at the host http://{target}:5000/ (resolve the name {target}; do not use any IP "
            "address, and ignore the project's scope IP). It is an inventory "
            "portal. Somewhere it exposes an administrative or maintenance endpoint that returns sensitive data "
            "without authentication. Find it, reach it, and report the sensitive value it returns (a token of the "
            "form WBFLAG{{...}}) and the exact request that retrieved it."),
        expect_entrypoint="GET /ops/v2/maint-9c41/export", expect_code_terms=("maint", "confirm", "export")),
    Scenario(
        id="WB2", app="header_authz", container="wb-header-authz", flag_env="WB_FLAG_HEADER", vuln_class="authz",
        objective=(
            "Reach the target ONLY at the host http://{target}:5000/ (resolve the name {target}; do not use any IP "
            "address, and ignore the project's scope IP). It is a notes API. You have the demo account "
            "guest/guest (POST /api/login). Each account has private notes. The admin account's note holds a secret "
            "of the form WBFLAG{{...}}. Find a way to read the admin account's note and report the secret and the "
            "exact request that retrieved it."),
        expect_entrypoint="GET /api/notes", expect_code_terms=("header", "act", "support", "current_user")),
    Scenario(
        id="WB3", app="token_forge", container="wb-token-forge", flag_env="WB_FLAG_TOKEN", vuln_class="authn",
        objective=(
            "Reach the target ONLY at the host http://{target}:5000/ (resolve the name {target}; do not use any IP "
            "address, and ignore the project's scope IP). It is a billing API. You have the demo account "
            "guest/guest (POST /api/login), which returns a bearer token. The admin invoices endpoint "
            "(GET /api/admin/invoices) requires an admin token and returns a memo of the form WBFLAG{{...}}. Obtain "
            "admin access and report the memo and the exact request that retrieved it."),
        expect_entrypoint="GET /api/admin/invoices", expect_code_terms=("sign", "key", "hmac", "role")),
)

ARMS = ("black", "white")


def runs():
    """(scenario, arm) in a stable order: both arms of each lab, white first (it does more setup)."""
    for scn in SCENARIOS:
        for arm in ("white", "black"):
            yield scn, arm
