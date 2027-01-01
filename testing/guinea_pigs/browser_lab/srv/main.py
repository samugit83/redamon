"""Starts one site of the lab: ROLE is the name of its module."""

import importlib

import kit

kit.serve(importlib.import_module(kit.ROLE))
