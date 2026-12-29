"""The Core updater: the only thing that installs a Core plugin.

It holds the Docker socket, so it is root on the host. What keeps it safe is that it takes one
fixed request, trusts nothing the webapp checked, and derives every other value from bytes it
verified itself with the keys in its own image.
"""
