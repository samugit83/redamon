"""One stage of the scan that writes a line to its log."""
from core_hooks.recon import ReconStage


def _hello(recon_data: dict, settings) -> dict:
    print("[+][ExampleCorePlugin] The example stage ran")
    return {"ran": True}


def register(hooks) -> None:
    hooks.add_stage(ReconStage(name="example_core_plugin_hello", place="osint", run=_hello))
