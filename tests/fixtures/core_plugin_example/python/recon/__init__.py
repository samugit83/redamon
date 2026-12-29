"""Two stages of the scan, and a tool that a person runs on its own."""
from core_hooks.features import core_feature_available
from core_hooks.recon import RAN_STATUSES, PartialTool, ReconHooks, ReconStage


def _hello(recon_data: dict, settings) -> dict:
    print("[+][ExampleCorePlugin] The example stage ran")
    return {"ran": True}


def _available(settings) -> bool:
    return core_feature_available("example_feature", payload=settings)


def _note(recon_data: dict, settings) -> dict:
    """What update_graph_from_example_core_plugin_note writes."""
    print("[+][ExampleCorePlugin] Leaving a note")
    return {"text": "The example plugin was here"}


def _alone(config: dict) -> dict:
    for domain in config["domains"]:
        print(f"[*][ExampleTool] {domain}")
    return {domain: RAN_STATUSES[0] for domain in config["domains"]}


def register(hooks: ReconHooks) -> None:
    hooks.add_stage(ReconStage(name="example_core_plugin_hello", place="osint", run=_hello))
    hooks.add_stage(ReconStage(
        name="example_core_plugin_note",
        place="active_scan",
        run=_note,
        enabled=_available,
        writes_graph=True,
        finding_sources=("example_core_plugin",),
        stealth_safe=True,
    ))
    hooks.add_partial_tool(PartialTool(tool_id="ExampleTool", run=_alone, ip_mode=True, stealth_safe=True))
