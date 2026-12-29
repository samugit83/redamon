"""The hooks a Core plugin may use. `core_hooks._runtime` is the core's own side of them: a
plugin never imports it.

Standard library only: the agent, recon, the orchestrator and the graph client all import this
package, each from its own image.
"""
