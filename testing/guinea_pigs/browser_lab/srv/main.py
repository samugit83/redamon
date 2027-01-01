"""Starts one site of the lab: ROLE is the name of its module."""

import importlib

import kit

site = importlib.import_module(kit.ROLE)
kit.serve(site.answer, getattr(site, "state_now", dict), getattr(site, "HIDDEN", ()))
