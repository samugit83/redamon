"""The slots the RoE ceiling's clock hands out, for the tests that check who takes one."""
from recon.helpers.request_pacer import WINDOW_S


def ceiling_slots(start, rps, n):
    """The first ``n`` slots at a ceiling of ``rps`` (a whole number) when every
    caller is waiting: ``rps`` of them ``1 / rps`` apart, then the next window."""
    return [start + k // rps * WINDOW_S + k % rps / rps for k in range(n)]
