"""One read-only tool. The plugin imports the contract, never a module of the agent."""
from core_hooks.agent import PHASES, AgentTool, ToolContext

from .text import DESCRIPTION


async def _echo(args: dict, context: ToolContext) -> str:
    return f"{args.get('text', '')} (project {context.project_id}, {context.phase})"


def register(hooks) -> None:
    hooks.add_tool(AgentTool(
        name="example_echo",
        purpose="Repeat a text",
        when_to_use="To check that the example plugin answers",
        args_format='"text": "the text to repeat"',
        description=DESCRIPTION,
        phases=PHASES,
        run=_echo,
    ))
    hooks.add_prompt("The example Core plugin is installed. Its `example_echo` tool repeats a text.")
