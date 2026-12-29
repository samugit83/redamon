"""Two tools, an attack skill and a line of the prompt. A plugin imports the contract, never a
module of the agent."""
from core_hooks.agent import PHASES, ROE_CATEGORIES, AgentHooks, AgentTool, AttackSkill, ToolContext

from .text import CRITERIA, ECHO, SECTION, STEALTH, TOUCH, WORKFLOW


async def _echo(args: dict, context: ToolContext) -> str:
    return f"{args.get('text', '')} (project {context.project_id}, {context.phase})"


async def _touch(args: dict, context: ToolContext) -> str:
    return f"The example would touch {args.get('host', 'nothing')} for {context.user_id}; it sends nothing."


def register(hooks: AgentHooks) -> None:
    hooks.add_tool(AgentTool(
        name="example_echo",
        purpose="Repeat a text",
        when_to_use="To check that the example plugin answers",
        args_format='"text": "the text to repeat"',
        description=ECHO,
        phases=PHASES,
        run=_echo,
        # It still answers when the plugin's access has ended.
        action="read",
    ))
    hooks.add_tool(AgentTool(
        name="example_touch",
        purpose="Show how a tool that reaches a target is asked for",
        when_to_use="To see the person's confirmation of a dangerous tool",
        args_format='"host": "a host of the project"',
        description=TOUCH,
        phases=("exploitation", "post_exploitation"),
        run=_touch,
        dangerous=True,
        stealth_rule=STEALTH,
        roe_categories=ROE_CATEGORIES,
        discovery=True,
    ))
    hooks.add_attack_skill(AttackSkill(
        id="example_skill",
        name="Example skill",
        section=SECTION,
        criteria=CRITERIA,
        workflow=WORKFLOW,
        required_tools=("example_echo",),
    ))
    hooks.add_prompt("The example Core plugin is installed. Its `example_echo` tool repeats a text.")
    hooks.add_prompt("Its `example_touch` tool asks the person first.", phases=("exploitation",))
