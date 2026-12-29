ECHO = (
    "**example_echo** (Example Core plugin)\n"
    "   - Repeats the text it is given, with the project and the phase of this run.\n"
    "   - It reads nothing and sends nothing: it only shows that the plugin is loaded."
)
TOUCH = (
    "**example_touch** (Example Core plugin)\n"
    "   - Names the host it is given, after a person has confirmed the call.\n"
    "   - It sends nothing: it only shows how a tool that reaches a target is asked for."
)
STEALTH = "example_touch: one host at a time, and never twice in a run."

SECTION = (
    "### example_skill - Example skill\n"
    "- The person asks to try the example plugin's skill, by that name.\n"
    "- Key distinction: any request about a target belongs to another class."
)
CRITERIA = "the request names the example plugin's skill"
WORKFLOW = (
    "## Example skill\n\n"
    "1. Call `example_echo` with the person's own words.\n"
    "2. Say what it answered, then finish."
)
