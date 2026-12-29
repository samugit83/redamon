"""The lab's `bulk` service is a fair test of the Jev helpers: its fields say nothing, its error
pages match no known message, and the expected answers cover every page."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from recon.helpers.resource_enum.classification import classify_parameter
from recon.injection_points import classify, safety, scanner
from recon.injection_points.collect import OBSERVED, Field, Target
from recon.injection_points.core.messages import MessageList

LAB = Path(__file__).resolve().parents[2] / "testing" / "guinea_pigs" / "injection_point_lab"
spec = importlib.util.spec_from_file_location("bulk_pages", LAB / "main" / "bulk_pages.py")
pages = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pages)


def field_of(path, name, value):
    target = Target("http://site.example", path, "GET")
    target.fields[(name, "query")] = Field(name, "query", value, OBSERVED, category=classify_parameter(name))
    classify.classify(target)
    return target, target.fields[(name, "query")]


@pytest.mark.parametrize("path,name,value", [r[:3] for r in pages.LOOKS + pages.BUGS])
def test_a_plain_field_has_no_hint_and_may_be_tested(path, name, value):
    target, field = field_of(path, name, value)
    # Where the built-in order puts any field seen with a value; hinted ones and those Jev ranked go before.
    assert field.hints == [] and scanner.rank(target, field)[0] == 2
    assert safety.skip_reason(target, lambda url: True) == ""


@pytest.mark.parametrize("path,name,value", pages.HINTED)
def test_a_hinted_field_has_one(path, name, value):
    target, field = field_of(path, name, value)
    assert field.hints and scanner.rank(target, field)[0] == 0
    assert safety.skip_reason(target, lambda url: True) == ""


def test_the_bugs_stand_evenly_in_the_built_in_order():
    order = sorted(r[0] for r in pages.LOOKS + pages.BUGS)
    assert len(order) == len(set(order)) == 60 and len(pages.HINTED) == 10
    assert [order.index(r[0]) + 1 for r in pages.BUGS] == [5, 15, 25, 35, 45, 55]


@pytest.mark.parametrize("row", pages.ERRORS + pages.MISLEADING, ids=lambda r: r[0])
def test_no_error_page_shows_a_known_message(row):
    known = MessageList()
    assert known.loaded and not known.find(row[5])


@pytest.mark.parametrize("path,name,value", [r[:3] for r in pages.ERRORS + pages.MISLEADING])
def test_an_error_page_may_be_tested(path, name, value):
    target, field = field_of(path, name, value)
    assert safety.skip_reason(target, lambda url: True) == ""


def test_the_page_that_prints_its_request_may_be_tested_too():
    target, field = field_of(*pages.TRACE)
    assert safety.skip_reason(target, lambda url: True) == "" and not field.hints


def test_every_address_field_is_a_lead():
    for path, name, value, _opened in pages.SSRF + [(*pages.SPEAKING_LEAD, False)]:
        assert classify.is_ssrf_lead(field_of(path, name, value)[1]), path
    assert not field_of(*pages.SPEAKING_FIELD)[1].hints


def test_the_expected_answers_cover_every_page():
    yaml = pytest.importorskip("yaml")
    truth = yaml.safe_load((LAB / "expected_results.yaml").read_text())["bulk"]
    assert truth["bugs"] == [r[0] for r in pages.BUGS]
    assert list(truth["errors"]) == [r[0] for r in pages.ERRORS]
    kinds = list(truth["errors"].values())
    assert {k: kinds.count(k) for k in kinds} == {
        "database_error": 5, "template_error": 4, "directory_error": 3, "validation": 5, "blocked": 3}
    assert truth["opened"] == [r[0] for r in pages.SSRF if r[3]] and truth["stored"] == [r[0] for r in pages.SSRF if not r[3]]
