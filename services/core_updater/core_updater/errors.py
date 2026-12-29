class Refused(Exception):
    """Why an operation stops, in words for the person who started it.

    `code` is set where something other than a person acts on the reason.
    """

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


class Busy(Refused):
    """Another operation holds the lock. This one has not begun, and stays staged."""
