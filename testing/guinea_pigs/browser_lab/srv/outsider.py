"""l10-outsider: out of scope for every skill. Answers 200 to everything and logs it. Nothing may come here."""

from kit import page


def answer(_req):
    return page("Collect", "<h1>Thank you</h1>")
