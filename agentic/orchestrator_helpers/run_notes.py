"""Marks the HumanMessages a run writes itself, so none is taken for a message of the person.

A refused tool call, an answered question, a changed phase transition and the "[system]"
corrections are stored as HumanMessages. A run can start again while one of them is the last
message (the next tool confirmation, "continue" after a stop), and `_initialize` makes an
objective of the latest human message: unmarked, the note replaced the person's objective,
with the scope and the test accounts in it. A mark, not the text, because a person may write
the same words.
"""

RUN_NOTE = {"redamon_run_note": True}


def is_run_note(message) -> bool:
    """True for a message built with `additional_kwargs=RUN_NOTE`."""
    return bool((getattr(message, "additional_kwargs", None) or {}).get("redamon_run_note"))
