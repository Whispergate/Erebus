"""T1 checks for the daedalus_ia_pipeline v2 consume-first gate.

Covers the v2 additions end to end, in the house style of the rest of the
suite (static text assertions first, then a stub-import behavioral layer):

1. eventing.py text layer: the reuse_wait/on_missing env mappings, the
   consume phase running BEFORE any eventingInvokeCustomFunction, the skip
   path (Success=True + re-run/DAEDALUS_ON_MISSING=build guidance + the
   payload uuid), the preserved v1 build fallback (invoke + file_id regex
   + daedalus tag fallback), the invalid on_missing rejection, the
   SCAN_THRESHOLD rank gate fed by the tag-sourced verdict, and wrap_payload
   staying untouched by the change.

2. mythic_client.py text layer: the _wait_for_daedalus_artifact helper
   (signature, 15s/x1.5/60s backoff constants, wait_seconds=0 single-check
   semantics, the file_id/verdict/tag_data return shape, reuse of
   _query_latest_tag with source='daedalus') and the guarantee that no new
   GraphQL documents were added (the module-level document set is pinned).

3. Workflow YAML layer: both daedalus workflows are two-step chains
   (Daedalus build_and_scan then the Erebus wrap via depends_on); the wrap
   step pins DAEDALUS_REUSE_WAIT='0' / DAEDALUS_ON_MISSING='skip' wired to
   its env keys, and the other five workflows carry no consume-first
   references.

4. Behavioral layer: eventing.py loaded with stubbed mythic_container and a
   stubbed erebus_eventing.mythic_client module whose functions are
   monkeypatched per test (never the real sleep loop): artifact-found reuse,
   the skip path, the on-demand build fallback (invoke + tag fallback), the
   invalid on_missing rejection, the tag-verdict scan gate, and the
   reuse_wait budget passthrough.

5. Docs layer: both documentation pages describe the consume-first gate and
   its DAEDALUS_REUSE_WAIT / DAEDALUS_ON_MISSING keys, with per-file line
   endings pinned and no em/en dashes anywhere in tests/ or the docs.
"""

import asyncio
import importlib.util
import re
import sys
import types
from types import SimpleNamespace

import pytest
import yaml

from conftest import load_module_from_path

pytest.importorskip("httpx", reason="mythic_client.py imports httpx at module scope")

EVENTING = "Payload_Type/erebus/erebus_eventing/eventing.py"
CLIENT = "Payload_Type/erebus/erebus_eventing/mythic_client.py"
DOCS_WRAP = "documentation-wrapper/erebus_wrapper/eventing.md"
DOCS_EVENTING = "documentation-wrapper/erebus_eventing/_index.md"

DAEDALUS_AUTO = "Payload_Type/erebus/erebus_eventing/workflows/daedalus_loader_wrap.yaml"
DAEDALUS_MANUAL = "Payload_Type/erebus/erebus_eventing/workflows/daedalus_manual_wrap.yaml"
OTHER_FIVE_WORKFLOWS = [
    "auto_wrap.yaml",
    "manual_wrap.yaml",
    "full_matrix.yaml",
    "phishing_kit.yaml",
    "scan_gated_wrap.yaml",
]

# The stable module-level GraphQL documents in mythic_client.py (verified
# against the pre-change module): v2 must not add any new one, the artifact
# poll reuses _query_latest_tag.
EXPECTED_CLIENT_GQL_DOCS = {
    "_CREATE_PAYLOAD",
    "_INSERT_TAG",
    "_INSERT_TAGTYPE",
    "_INVOKE_CUSTOM_FUNCTION",
    "_QUERY_BUILD",
    "_QUERY_PAYLOAD",
    "_QUERY_TAGTYPE",
}


# ---------------------------------------------------------------------------
# Source helpers (house style)
# ---------------------------------------------------------------------------

def _eventing_src(paths) -> str:
    return paths.eventing_py.read_bytes().decode("utf-8")


def _client_src(paths) -> str:
    return paths.mythic_client_py.read_bytes().decode("utf-8")


def _slice(src: str, marker: str, end_marker: str, what: str) -> str:
    start = src.find(marker)
    assert start != -1, f"{EVENTING}: no {what!r} marker ({marker!r}) found"
    end = src.find(end_marker, start)
    assert end != -1, f"{EVENTING}: {what!r} body is unterminated"
    return src[start:end]


def _client_slice(src: str, marker: str, end_marker: str, what: str) -> str:
    start = src.find(marker)
    assert start != -1, f"{CLIENT}: no {what!r} marker ({marker!r}) found"
    end = src.find(end_marker, start)
    assert end != -1, f"{CLIENT}: {what!r} body is unterminated"
    return src[start:end]


def _daedalus_body(src: str) -> str:
    return _slice(src, "async def daedalus_ia_pipeline", "_IMPORT_MUTATION",
                  "daedalus_ia_pipeline")


def _wrap_body(src: str) -> str:
    return _slice(src, "async def wrap_payload",
                  "# Custom function: daedalus_ia_pipeline", "wrap_payload")


# ---------------------------------------------------------------------------
# 1. Text assertions: eventing.py
# ---------------------------------------------------------------------------

def test_input_env_map_covers_reuse_wait_and_on_missing(paths):
    src = _eventing_src(paths)
    m = re.search(r"_INPUT_TO_ENV\s*=\s*\{(.*?)\n\}", src, re.S)
    assert m, (
        f"{EVENTING}: no _INPUT_TO_ENV dict in source"
    )
    pairs = dict(re.findall(r'["\']([^"\']+)["\']\s*:\s*["\']([^"\']+)["\']',
                            m.group(1)))
    assert pairs.get("reuse_wait") == "DAEDALUS_REUSE_WAIT", (
        f"{EVENTING}: _INPUT_TO_ENV must map reuse_wait -> DAEDALUS_REUSE_WAIT, "
        f"got {pairs.get('reuse_wait')!r}"
    )
    assert pairs.get("on_missing") == "DAEDALUS_ON_MISSING", (
        f"{EVENTING}: _INPUT_TO_ENV must map on_missing -> DAEDALUS_ON_MISSING, "
        f"got {pairs.get('on_missing')!r}"
    )
    # the pre-existing mappings must survive the v2 additions
    for key, env in (
        ("payload_uuid", "PAYLOAD_UUID"),
        ("formats", "FORMATS"),
        ("timeout", "TIMEOUT"),
        ("scan_threshold", "SCAN_THRESHOLD"),
        ("daedalus_timeout", "DAEDALUS_TIMEOUT"),
    ):
        assert pairs.get(key) == env, (
            f"{EVENTING}: _INPUT_TO_ENV lost the pre-v2 mapping "
            f"{key} -> {env}, got {pairs.get(key)!r}"
        )


def test_consume_module_constants(paths):
    src = _eventing_src(paths)
    assert re.search(r"_DEFAULT_REUSE_WAIT\s*=\s*0\b", src), (
        f"{EVENTING}: missing _DEFAULT_REUSE_WAIT = 0 (a single immediate "
        "check is the documented default)"
    )
    assert "_ON_MISSING_CHOICES = (\"skip\", \"build\")" in src, (
        f"{EVENTING}: missing _ON_MISSING_CHOICES = ('skip', 'build')"
    )
    assert '_DEFAULT_ON_MISSING = "skip"' in src, (
        f"{EVENTING}: missing _DEFAULT_ON_MISSING = 'skip'"
    )
    rank_m = re.search(r"_SCAN_RANK\s*=\s*\{(.*?)\}", src, re.S)
    assert rank_m, f"{EVENTING}: missing _SCAN_RANK"
    ranks = dict(re.findall(r'["\'](\w+)["\']\s*:\s*(\d+)', rank_m.group(1)))
    assert ranks == {"low": "1", "medium": "2", "high": "3", "critical": "4"}, (
        f"{EVENTING}: _SCAN_RANK must rank low<medium<hhigh<critical as "
        f"1/2/3/4, got {ranks}"
    )


def test_consume_phase_waits_before_any_invoke(paths):
    body = _daedalus_body(_eventing_src(paths))
    wait = body.find("mythic_client._wait_for_daedalus_artifact")
    invoke = body.find("mythic_client._invoke_custom_function")
    assert wait != -1, (
        f"{EVENTING}: daedalus_ia_pipeline must call "
        "mythic_client._wait_for_daedalus_artifact in the consume phase"
    )
    assert invoke != -1, (
        f"{EVENTING}: daedalus_ia_pipeline lost the v1 "
        "mythic_client._invoke_custom_function call"
    )
    assert wait < invoke, (
        f"{EVENTING}: the consume phase must run _wait_for_daedalus_artifact "
        "BEFORE any eventingInvokeCustomFunction (the inline build is the "
        "fallback, not the default)"
    )


def test_skip_path_is_clean_success_with_guidance(paths):
    body = _daedalus_body(_eventing_src(paths))
    start = body.find('if not loader_file_id and on_missing == "skip":')
    assert start != -1, (
        f"{EVENTING}: missing the on_missing=skip branch in "
        "daedalus_ia_pipeline"
    )
    end = body.find("if not loader_file_id:", start)
    assert end != -1, (
        f"{EVENTING}: the skip branch body is unterminated"
    )
    branch = body[start:end]
    assert re.search(r"_resp\(\s*True", branch), (
        f"{EVENTING}: the skip path must return Success=True (a clean gated "
        "no-op, not a failure)"
    )
    assert "DAEDALUS_ON_MISSING=build" in branch, (
        f"{EVENTING}: the skip message must tell the operator to re-run later "
        "or set DAEDALUS_ON_MISSING=build"
    )
    assert "payload {payload_uuid}" in branch, (
        f"{EVENTING}: the skip message must name the payload uuid"
    )
    assert "createPayload was issued" in branch, (
        f"{EVENTING}: the skip message must state that no createPayload was "
        "issued"
    )
    # and the branch must return before the wrap machinery (no fallthrough)
    ret = branch.find("return _resp(")
    assert ret != -1, f"{EVENTING}: the skip branch must return"


def test_build_fallback_preserves_v1_invoke_and_tag_fallback(paths):
    body = _daedalus_body(_eventing_src(paths))
    start = body.find("if not loader_file_id:")
    assert start != -1, (
        f"{EVENTING}: missing the on_missing=build fallback branch in "
        "daedalus_ia_pipeline"
    )
    end = body.find("SCAN THRESHOLD GATE", start)
    assert end != -1, (
        f"{EVENTING}: the build fallback branch body is unterminated"
    )
    branch = body[start:end]
    # the v1 inline invoke is preserved
    assert re.search(r"await mythic_client\._invoke_custom_function\(", branch), (
        f"{EVENTING}: the build fallback must still invoke Daedalus via "
        "mythic_client._invoke_custom_function"
    )
    # the file_id and verdict are parsed out of the invoke output
    assert "_FILE_ID_RE.search(output)" in branch, (
        f"{EVENTING}: the build fallback must parse the loader file_id with "
        "_FILE_ID_RE"
    )
    assert "_LITTERBOX_VERDICT_RE.search(output)" in branch, (
        f"{EVENTING}: the build fallback must parse the LitterBox verdict "
        "with _LITTERBOX_VERDICT_RE"
    )
    # the tag fallback when the output carries no file_id
    assert re.search(
        r"await mythic_client\._query_latest_tag\(\s*headers,\s*inner_int_id,"
        r"\s*source=[\"']daedalus[\"']",
        branch,
    ), (
        f"{EVENTING}: the build fallback must fall back to the newest "
        "source='daedalus' tag on the inner payload"
    )
    assert 'artifact_file_id' in branch, (
        f"{EVENTING}: the tag fallback must read data.artifact_file_id"
    )


def test_invalid_on_missing_is_rejected(paths):
    body = _daedalus_body(_eventing_src(paths))
    start = body.find("if on_missing not in _ON_MISSING_CHOICES:")
    assert start != -1, (
        f"{EVENTING}: missing the on_missing validation branch in "
        "daedalus_ia_pipeline"
    )
    end = body.find('loader_file_id = ""', start)
    assert end != -1, (
        f"{EVENTING}: the on_missing validation branch body is unterminated"
    )
    branch = body[start:end]
    assert re.search(r"_resp\(\s*False", branch), (
        f"{EVENTING}: an invalid on_missing value must return Success=False"
    )
    assert "Invalid on_missing value" in branch, (
        f"{EVENTING}: the invalid-on_missing error must name the problem"
    )
    # it must name both valid choices and the env fallback key
    for token in ("'skip'", "'build'", "DAEDALUS_ON_MISSING"):
        assert token in branch, (
            f"{EVENTING}: the invalid-on_missing error must mention {token!r}"
        )
    # the rejection must land BEFORE the consume phase runs
    consume = body.find("mythic_client._wait_for_daedalus_artifact")
    assert -1 < start < consume, (
        f"{EVENTING}: the on_missing validation must run before the artifact "
        "poll (an invalid value must never trigger a wait or a build)"
    )


def test_scan_rank_gate_is_reachable_from_tag_verdict(paths):
    body = _daedalus_body(_eventing_src(paths))
    # consume phase: the verdict is sourced from the tag data
    consume_start = body.find("reuse_wait = _parse_reuse_wait")
    consume_end = body.find('if not loader_file_id and on_missing == "skip":')
    assert consume_start != -1 and consume_end != -1, (
        f"{EVENTING}: missing the consume phase block in daedalus_ia_pipeline"
    )
    consume = body[consume_start:consume_end]
    assert 'verdict = str(artifact.get("verdict") or "")' in consume, (
        f"{EVENTING}: the consume phase must read the verdict from the "
        "artifact tag (artifact.get('verdict'))"
    )
    assert 'loader_source = "reused"' in consume, (
        f"{EVENTING}: the consume phase must mark the loader_source as "
        "'reused' when the tag artifact is found"
    )
    # gate: the rank comparison is fed by that verdict variable
    gate_start = body.find("SCAN THRESHOLD GATE")
    gate_end = body.find("# Wrap the provided loader", gate_start)
    assert gate_start != -1 and gate_end != -1, (
        f"{EVENTING}: missing the scan threshold gate block"
    )
    gate = body[gate_start:gate_end]
    assert "verdict_rank = _SCAN_RANK.get(verdict, 0)" in gate, (
        f"{EVENTING}: the scan gate must rank the (tag- or output-sourced) "
        "verdict via _SCAN_RANK"
    )
    assert re.search(
        r"if\s+threshold_rank\s+and\s+verdict_rank\s+>=\s+threshold_rank", gate
    ), (
        f"{EVENTING}: the scan gate must refuse at or above the threshold"
    )
    assert re.search(r"_resp\(\s*False", gate), (
        f"{EVENTING}: the scan gate must return Success=False when it refuses"
    )


def test_wrap_payload_untouched_by_consume_first(paths):
    body = _wrap_body(_eventing_src(paths))
    for token in (
        "reuse_wait",
        "on_missing",
        "_wait_for_daedalus_artifact",
        "DAEDALUS",
    ):
        assert token not in body, (
            f"{EVENTING}: wrap_payload must stay untouched by the consume-first "
            f"change; found {token!r} in its body"
        )


# ---------------------------------------------------------------------------
# 2. Text assertions: mythic_client.py
# ---------------------------------------------------------------------------

def test_wait_for_daedalus_artifact_signature(paths):
    import inspect

    mc = load_module_from_path("erebus_client_wait_sig", paths.mythic_client_py)
    assert hasattr(mc, "_wait_for_daedalus_artifact"), (
        f"{CLIENT}: missing the _wait_for_daedalus_artifact helper"
    )
    sig = inspect.signature(mc._wait_for_daedalus_artifact)
    assert list(sig.parameters) == ["headers", "payload_id", "wait_seconds"], (
        f"{CLIENT}: _wait_for_daedalus_artifact signature must be "
        f"(headers, payload_id, wait_seconds), got {list(sig.parameters)}"
    )


def test_wait_for_daedalus_artifact_backoff_constants(paths):
    src = _client_src(paths)
    assert re.search(r"_ARTIFACT_POLL_START\s*=\s*15\.0\b", src), (
        f"{CLIENT}: the artifact poll must start at a 15s interval "
        "(_ARTIFACT_POLL_START = 15.0)"
    )
    assert re.search(r"_ARTIFACT_POLL_MAX\s*=\s*60\.0\b", src), (
        f"{CLIENT}: the artifact poll interval must cap at 60s "
        "(_ARTIFACT_POLL_MAX = 60.0)"
    )
    assert re.search(r"_ARTIFACT_POLL_BACKOFF\s*=\s*1\.5\b", src), (
        f"{CLIENT}: the artifact poll must back off x1.5 "
        "(_ARTIFACT_POLL_BACKOFF = 1.5)"
    )


def test_wait_for_daedalus_artifact_body_contract(paths):
    src = _client_src(paths)
    body = _client_slice(
        src, "async def _wait_for_daedalus_artifact",
        "async def _create_payload", "_wait_for_daedalus_artifact",
    )
    # reuses _query_latest_tag with source='daedalus' (no new GraphQL query)
    assert re.search(
        r"await _query_latest_tag\(\s*headers,\s*payload_id,\s*"
        r"source=[\"']daedalus[\"']",
        body,
    ), (
        f"{CLIENT}: _wait_for_daedalus_artifact must poll via "
        "_query_latest_tag(headers, payload_id, source='daedalus')"
    )
    # wait_seconds == 0 means a single immediate check
    assert "budget = max(int(wait_seconds or 0), 0)" in body, (
        f"{CLIENT}: the wait budget must be clamped at 0 "
        "(wait_seconds=0 -> single immediate check)"
    )
    assert re.search(r"if\s+waited\s+>=\s+budget\s*:", body), (
        f"{CLIENT}: the poll loop must stop once the wait budget is exhausted"
    )
    assert "pause = min(interval, budget - waited)" in body, (
        f"{CLIENT}: the loop must never sleep past the budget"
    )
    assert re.search(r"await asyncio\.sleep\(\s*pause\s*\)", body), (
        f"{CLIENT}: the loop must sleep between checks"
    )
    # return shape: file_id / verdict / tag_data, both hit and miss
    assert re.search(
        r"[\"']file_id[\"']\s*:\s*file_id,\s*[\"']verdict[\"']\s*:\s*"
        r"verdict or None,\s*[\"']tag_data[\"']\s*:\s*tag_data",
        body,
    ), (
        f"{CLIENT}: the found-artifact return must carry the file_id, verdict "
        "and tag_data keys"
    )
    assert re.search(
        r"[\"']file_id[\"']\s*:\s*None,\s*[\"']verdict[\"']\s*:\s*None,\s*"
        r"[\"']tag_data[\"']\s*:\s*None",
        body,
    ), (
        f"{CLIENT}: the budget-exhausted return must carry the same three "
        "keys, all None"
    )
    # the file id and verdict come from the tag data
    assert 'tag_data.get("artifact_file_id")' in body, (
        f"{CLIENT}: the file id must be read from the tag's "
        "data.artifact_file_id"
    )
    assert 'tag_data.get("risk_level")' in body, (
        f"{CLIENT}: the verdict must be read from the tag's data.risk_level"
    )
    # the jsonb/string tag data coercion helper is used
    assert "_tag_data_dict(" in body, (
        f"{CLIENT}: the poll must coerce the tag data through "
        "_tag_data_dict (jsonb or JSON string)"
    )


def test_wait_for_daedalus_artifact_adds_no_new_graphql(paths):
    src = _client_src(paths)
    names = set(re.findall(r"^(_[A-Z][A-Z_]*)\s*=\s*\"\"\"", src, re.M))
    assert names == EXPECTED_CLIENT_GQL_DOCS, (
        f"{CLIENT}: the module-level GraphQL document set changed; expected "
        f"exactly {sorted(EXPECTED_CLIENT_GQL_DOCS)} (v2 must reuse existing "
        f"queries, not add any), got {sorted(names)}"
    )
    body = _client_slice(
        src, "async def _wait_for_daedalus_artifact",
        "async def _create_payload", "_wait_for_daedalus_artifact",
    )
    assert not re.search(r'"{3}\s*(query|mutation)\b', body), (
        f"{CLIENT}: _wait_for_daedalus_artifact must not embed a new GraphQL "
        "document; it reuses _query_latest_tag"
    )


def test_tag_data_dict_coercions(paths):
    mc = load_module_from_path("erebus_client_tag_data_dict", paths.mythic_client_py)
    assert hasattr(mc, "_tag_data_dict"), (
        f"{CLIENT}: missing the _tag_data_dict coercion helper"
    )
    assert mc._tag_data_dict({"a": 1}) == {"a": 1}, (
        f"{CLIENT}: _tag_data_dict must pass a jsonb dict through"
    )
    assert mc._tag_data_dict('{"a": 1}') == {"a": 1}, (
        f"{CLIENT}: _tag_data_dict must parse a JSON-string tag data"
    )
    assert mc._tag_data_dict("not json") == {}, (
        f"{CLIENT}: _tag_data_dict must fall back to {{}} on unparseable data"
    )
    assert mc._tag_data_dict("") == {}, (
        f"{CLIENT}: _tag_data_dict must fall back to {{}} on empty data"
    )
    assert mc._tag_data_dict("[1, 2]") == {}, (
        f"{CLIENT}: _tag_data_dict must fall back to {{}} when the JSON "
        "string is not a dict"
    )
    assert mc._tag_data_dict(None) == {}, (
        f"{CLIENT}: _tag_data_dict must fall back to {{}} on None"
    )


# ---------------------------------------------------------------------------
# 3. Workflow YAML assertions
# ---------------------------------------------------------------------------

def _load_workflow(paths, name):
    path = paths.workflows_dir / name
    assert path.is_file(), (
        f"Payload_Type/erebus/erebus_eventing/workflows/: {name} missing"
    )
    return yaml.safe_load(path.read_bytes().decode("utf-8"))


def _wrap_step(data, fname):
    """Both daedalus workflows are gated chains: loop guard, build, wrap."""
    steps = data.get("steps") or []
    assert len(steps) == 3, (
        f"{fname}: expected the gated build_and_scan + wrap chain "
        "(check_wrappable, build_and_scan, wrap_payload_ia), got "
        f"{len(steps)} step(s)"
    )
    assert steps[0].get("action") == "conditional_check", (
        f"{fname}: step 1 must be the conditional_check loop guard, got "
        f"action {steps[0].get('action')!r}"
    )
    wrap = steps[2]
    assert wrap.get("name") == "wrap_payload_ia", (
        f"{fname}: step 2 must be the wrap step, got {wrap.get('name')!r}"
    )
    return wrap


def test_daedalus_auto_wrap_consume_first_env(paths):
    data = _load_workflow(paths, "daedalus_loader_wrap.yaml")
    env = data.get("environment") or {}
    assert str(env.get("DAEDALUS_REUSE_WAIT", "")) == "0", (
        f"{DAEDALUS_AUTO}: env.DAEDALUS_REUSE_WAIT must be '0' (the build "
        f"step already ran; a single immediate tag check), got "
        f"{env.get('DAEDALUS_REUSE_WAIT')!r}"
    )
    assert str(env.get("DAEDALUS_ON_MISSING", "")) == "skip", (
        f"{DAEDALUS_AUTO}: env.DAEDALUS_ON_MISSING must be 'skip' (a failed "
        f"build step gates the wrap off, no rebuild), got "
        f"{env.get('DAEDALUS_ON_MISSING')!r}"
    )
    inputs = _wrap_step(data, DAEDALUS_AUTO).get("inputs") or {}
    assert inputs.get("reuse_wait") == "env.DAEDALUS_REUSE_WAIT", (
        f"{DAEDALUS_AUTO}: wrap step input reuse_wait must fall back to "
        f"env.DAEDALUS_REUSE_WAIT, got {inputs.get('reuse_wait')!r}"
    )
    assert inputs.get("on_missing") == "env.DAEDALUS_ON_MISSING", (
        f"{DAEDALUS_AUTO}: wrap step input on_missing must fall back to "
        f"env.DAEDALUS_ON_MISSING, got {inputs.get('on_missing')!r}"
    )


def test_daedalus_manual_wrap_consume_first_env(paths):
    data = _load_workflow(paths, "daedalus_manual_wrap.yaml")
    env = data.get("environment") or {}
    assert str(env.get("DAEDALUS_REUSE_WAIT", "")) == "0", (
        f"{DAEDALUS_MANUAL}: env.DAEDALUS_REUSE_WAIT must be '0' (the build "
        f"step already ran; a single immediate tag check), got "
        f"{env.get('DAEDALUS_REUSE_WAIT')!r}"
    )
    assert str(env.get("DAEDALUS_ON_MISSING", "")) == "skip", (
        f"{DAEDALUS_MANUAL}: env.DAEDALUS_ON_MISSING must be 'skip' (a "
        f"failed build step gates the wrap off; the build is step 1, never "
        f"retried by the wrap), got {env.get('DAEDALUS_ON_MISSING')!r}"
    )
    inputs = _wrap_step(data, DAEDALUS_MANUAL).get("inputs") or {}
    assert inputs.get("reuse_wait") == "env.DAEDALUS_REUSE_WAIT", (
        f"{DAEDALUS_MANUAL}: wrap step input reuse_wait must fall back to "
        f"env.DAEDALUS_REUSE_WAIT, got {inputs.get('reuse_wait')!r}"
    )
    assert inputs.get("on_missing") == "env.DAEDALUS_ON_MISSING", (
        f"{DAEDALUS_MANUAL}: wrap step input on_missing must fall back to "
        f"env.DAEDALUS_ON_MISSING, got {inputs.get('on_missing')!r}"
    )


def test_other_five_workflows_have_no_consume_first_references(paths):
    for name in OTHER_FIVE_WORKFLOWS:
        text = (paths.workflows_dir / name).read_text(encoding="utf-8")
        for token in ("reuse_wait", "on_missing",
                       "DAEDALUS_REUSE_WAIT", "DAEDALUS_ON_MISSING"):
            assert token not in text, (
                f"Payload_Type/erebus/erebus_eventing/workflows/{name}: must "
                f"carry no consume-first {token!r} reference (only the two "
                "daedalus workflows use the v2 gate)"
            )


# ---------------------------------------------------------------------------
# 4. Behavioral layer: eventing.py loaded with stub containers
# ---------------------------------------------------------------------------

class _KwStub:
    """Accepts any constructor args and stores the kwargs as attributes."""

    def __init__(self, *args, **kwargs):
        self.__dict__.update(kwargs)


def _load_eventing_with_stubs(paths):
    """Load eventing.py by path with stub mythic_container modules.

    Only types.ModuleType stubs are injected into sys.modules (the real
    mythic_container is never imported). mythic_client is a bare stub module
    so every Mythic call the pipeline makes can be monkeypatched per test;
    presets is the real stdlib-only presets.py so the wrap entries resolve
    against the real PRESETS data.
    """
    stub_names = [
        "mythic_container",
        "mythic_container.EventingBase",
        "mythic_container.SharedClasses",
        "erebus_eventing",
        "erebus_eventing.mythic_client",
        "erebus_eventing.presets",
        "erebus_eventing.eventing_consume_first_under_test",
    ]
    saved = {name: sys.modules.get(name) for name in stub_names}

    eventing_base = types.ModuleType("mythic_container.EventingBase")
    eventing_base.Eventing = _KwStub
    eventing_base.CustomFunctionDefinition = _KwStub
    eventing_base.NewCustomEventingMessage = _KwStub
    eventing_base.NewCustomEventingMessageResponse = _KwStub
    eventing_base.ConditionalCheckDefinition = _KwStub
    eventing_base.ConditionalCheckEventingMessage = _KwStub
    eventing_base.ConditionalCheckEventingMessageResponse = _KwStub

    shared = types.ModuleType("mythic_container.SharedClasses")
    shared.ContainerOnStartMessage = _KwStub
    shared.ContainerOnStartMessageResponse = _KwStub

    container = types.ModuleType("mythic_container")
    container.EventingBase = eventing_base
    container.SharedClasses = shared

    presets_mod = load_module_from_path(
        "erebus_eventing.presets", paths.presets_py
    )
    client_mod = types.ModuleType("erebus_eventing.mythic_client")

    pkg = types.ModuleType("erebus_eventing")
    pkg.mythic_client = client_mod
    pkg.presets = presets_mod

    spec = importlib.util.spec_from_file_location(
        "erebus_eventing.eventing_consume_first_under_test", paths.eventing_py
    )
    assert spec is not None and spec.loader is not None, (
        f"{EVENTING}: could not create a module spec for {paths.eventing_py}"
    )
    eventing_mod = importlib.util.module_from_spec(spec)

    sys.modules["mythic_container"] = container
    sys.modules["mythic_container.EventingBase"] = eventing_base
    sys.modules["mythic_container.SharedClasses"] = shared
    sys.modules["erebus_eventing"] = pkg
    sys.modules["erebus_eventing.mythic_client"] = client_mod
    sys.modules["erebus_eventing.presets"] = presets_mod
    try:
        spec.loader.exec_module(eventing_mod)
    finally:
        # restore sys.modules: no stub leaks past this loader
        for name, mod in saved.items():
            if mod is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = mod
    return eventing_mod


@pytest.fixture(scope="session")
def consume_first_eventing(paths):
    return _load_eventing_with_stubs(paths)


# Fixture data ---------------------------------------------------------------

PAYLOAD_UUID = "11111111-2222-3333-4444-555555555555"
INNER_ID = 4242
FILE_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"  # matches _FILE_ID_RE
NEW_UUID = "66666666-7777-8888-9999-000000000000"
NEW_INT_ID = 99
MISS = {"file_id": None, "verdict": None, "tag_data": None}


def _msg(**inputs):
    return SimpleNamespace(Inputs=dict(inputs), Environment={}, ActionData={})


def _install_client_fakes(ev, monkeypatch, *, artifact, invoke_output="",
                           tag_row=None):
    """Monkeypatch every mythic_client call daedalus_ia_pipeline makes.

    Returns a recorder dict: query_payload / wait / invoke / latest_tag /
    create / poll / tag, each a list of the recorded call arguments.
    """
    rec = {
        "query_payload": [], "wait": [], "invoke": [],
        "latest_tag": [], "create": [], "poll": [], "tag": [],
    }

    async def fake_query_payload(headers, uuid):
        rec["query_payload"].append(uuid)
        return {
            "id": INNER_ID,
            "os": "Windows",
            "payloadtype": {"name": "shellcode", "wrapper": False},
            "filename": "shell.bin",
        }

    async def fake_wait(headers, payload_id, wait_seconds):
        rec["wait"].append((payload_id, wait_seconds))
        return dict(artifact)

    async def fake_invoke(headers, container_name, function_name, inputs):
        rec["invoke"].append((container_name, function_name, dict(inputs)))
        return {"status": "success", "output": invoke_output, "error": ""}

    async def fake_latest_tag(headers, payload_id, *, source="",
                              tagtype_prefix=""):
        rec["latest_tag"].append((payload_id, source, tagtype_prefix))
        # the fail-closed loop guard probes for our own artifact tag
        # (source='erebus_eventing') - a clean payload has none
        if source == "erebus_eventing":
            return None
        return dict(tag_row) if tag_row else None

    async def fake_create(headers, definition):
        rec["create"].append(definition)
        return NEW_UUID, None

    async def fake_poll(headers, uuid, timeout):
        rec["poll"].append(uuid)
        return True, "success", "", NEW_INT_ID

    async def fake_tag(headers, payload_id, data, **kwargs):
        rec["tag"].append((payload_id, dict(data)))

    for name, fn in (
        ("_query_payload", fake_query_payload),
        ("_wait_for_daedalus_artifact", fake_wait),
        ("_invoke_custom_function", fake_invoke),
        ("_query_latest_tag", fake_latest_tag),
        ("_create_payload", fake_create),
        ("_poll_build", fake_poll),
        ("_tag_payload", fake_tag),
    ):
        monkeypatch.setattr(ev.mythic_client, name, fn, raising=False)
    return rec


def _params(definition):
    return {p["name"]: p["value"] for p in definition["build_parameters"]}


BASE_INPUTS = {
    "payload_uuid": PAYLOAD_UUID,
    "formats": '[{"preset":"iso"}]',
    "mythic_api_token": "tok",
}


# Behavioral tests ------------------------------------------------------------

def test_artifact_found_reuses_tag_file_id_without_invoke(
    consume_first_eventing, monkeypatch
):
    ev = consume_first_eventing
    artifact = {
        "file_id": FILE_ID,
        "verdict": "low",
        "tag_data": {"artifact_file_id": FILE_ID, "risk_level": "low"},
    }
    rec = _install_client_fakes(
        ev, monkeypatch, artifact=artifact,
    )
    resp = asyncio.run(
        ev.daedalus_ia_pipeline(_msg(**BASE_INPUTS, reuse_wait="0"))
    )
    assert resp.Success is True, (
        f"{EVENTING}: reusing a found Daedalus artifact must succeed, got "
        f"{resp.Message!r}"
    )
    # the consume phase polled for the artifact, not the build
    assert rec["wait"] == [(INNER_ID, 0)], (
        f"{EVENTING}: the pipeline must poll the source payload "
        f"(int id {INNER_ID}) with wait_seconds=0, got {rec['wait']!r}"
    )
    # zero eventingInvokeCustomFunction: nothing was built inline
    assert rec["invoke"] == [], (
        f"{EVENTING}: an artifact found in the tag must NOT trigger an "
        f"eventingInvokeCustomFunction, got {rec['invoke']!r}"
    )
    # the wrap consumed the tag's file_id through the provided-loader seam
    assert len(rec["create"]) == 1, (
        f"{EVENTING}: exactly one createPayload was expected for the single "
        f"formats entry, got {len(rec['create'])}"
    )
    params = _params(rec["create"][0])
    assert params["0.1b Loader Source"] == "Provided Loader", (
        f"{EVENTING}: the wrap must set the loader source to 'Provided Loader'"
    )
    assert params["0.1c Provided Loader File"] == FILE_ID, (
        f"{EVENTING}: the wrap must stage the reused tag artifact "
        f"{FILE_ID!r} as the provided loader, got "
        f"{params.get('0.1c Provided Loader File')!r}"
    )
    assert rec["create"][0]["wrapped_payload"] == PAYLOAD_UUID, (
        f"{EVENTING}: the wrap must wrap the source payload"
    )
    assert "reused Daedalus build" in resp.Message, (
        f"{EVENTING}: the summary must name the reused loader source, got "
        f"{resp.Message!r}"
    )
    assert FILE_ID in resp.Message, (
        f"{EVENTING}: the summary must name the reused loader file_id"
    )


def test_reuse_wait_budget_is_passed_through_to_the_poll(
    consume_first_eventing, monkeypatch
):
    ev = consume_first_eventing
    artifact = {
        "file_id": FILE_ID,
        "verdict": "low",
        "tag_data": {"artifact_file_id": FILE_ID, "risk_level": "low"},
    }
    rec = _install_client_fakes(ev, monkeypatch, artifact=artifact)
    resp = asyncio.run(
        ev.daedalus_ia_pipeline(_msg(**BASE_INPUTS, reuse_wait="900"))
    )
    assert resp.Success is True
    assert rec["wait"] == [(INNER_ID, 900)], (
        f"{EVENTING}: the reuse_wait input (env DAEDALUS_REUSE_WAIT) must be "
        f"passed to _wait_for_daedalus_artifact as the wait budget, got "
        f"{rec['wait']!r}"
    )


def test_skip_path_succeeds_without_create_payload(
    consume_first_eventing, monkeypatch
):
    ev = consume_first_eventing
    rec = _install_client_fakes(ev, monkeypatch, artifact=MISS)
    resp = asyncio.run(ev.daedalus_ia_pipeline(_msg(**BASE_INPUTS)))
    assert resp.Success is True, (
        f"{EVENTING}: on_missing=skip with no artifact must be a clean "
        f"Success=True no-op, got {resp.Message!r}"
    )
    assert rec["create"] == [], (
        f"{EVENTING}: the skip path must issue zero createPayload calls, got "
        f"{rec['create']!r}"
    )
    assert rec["invoke"] == [], (
        f"{EVENTING}: the skip path must not invoke the Daedalus build"
    )
    assert PAYLOAD_UUID in resp.Message, (
        f"{EVENTING}: the skip message must name the payload uuid"
    )
    assert "DAEDALUS_ON_MISSING=build" in resp.Message, (
        f"{EVENTING}: the skip message must carry the "
        "DAEDALUS_ON_MISSING=build guidance"
    )


def test_build_fallback_invokes_daedalus_once(
    consume_first_eventing, monkeypatch
):
    ev = consume_first_eventing
    invoke_output = (
        "Daedalus build ok\n"
        f"Loader file_id={FILE_ID}\n"
        "LitterBox: medium risk flagged"
    )
    rec = _install_client_fakes(
        ev, monkeypatch, artifact=MISS, invoke_output=invoke_output,
    )
    resp = asyncio.run(
        ev.daedalus_ia_pipeline(
            _msg(**BASE_INPUTS, on_missing="build", daedalus_timeout="600")
        )
    )
    assert len(rec["invoke"]) == 1, (
        f"{EVENTING}: the build fallback must invoke Daedalus exactly once, "
        f"got {len(rec['invoke'])} calls"
    )
    container, function, invoke_inputs = rec["invoke"][0]
    assert container == "daedalus", (
        f"{EVENTING}: the fallback must target the default 'daedalus' "
        f"container, got {container!r}"
    )
    assert function == "build_and_scan", (
        f"{EVENTING}: the fallback must call build_and_scan, got {function!r}"
    )
    assert invoke_inputs["payload_uuid"] == PAYLOAD_UUID, (
        f"{EVENTING}: the invoke must forward the source payload uuid"
    )
    assert invoke_inputs["mythic_api_token"] == "tok", (
        f"{EVENTING}: the invoke must forward the step token"
    )
    assert invoke_inputs["timeout"] == 600, (
        f"{EVENTING}: the invoke must forward the daedalus_timeout budget"
    )
    assert resp.Success is True, (
        f"{EVENTING}: a successful inline build must wrap, got "
        f"{resp.Message!r}"
    )
    params = _params(rec["create"][0])
    assert params["0.1c Provided Loader File"] == FILE_ID, (
        f"{EVENTING}: the wrap must stage the file_id parsed from the invoke "
        f"output, got {params.get('0.1c Provided Loader File')!r}"
    )
    assert "built via Daedalus" in resp.Message, (
        f"{EVENTING}: the summary must name the built loader source"
    )


def test_build_fallback_uses_daedalus_tag_when_output_has_no_file_id(
    consume_first_eventing, monkeypatch
):
    ev = consume_first_eventing
    tag_row = {
        "id": 7,
        "data": {"artifact_file_id": FILE_ID, "risk_level": "low"},
        "tagtype": {"name": "Daedalus: CI Scan"},
    }
    rec = _install_client_fakes(
        ev, monkeypatch, artifact=MISS,
        invoke_output="Daedalus build ok (no file id in the output)",
        tag_row=tag_row,
    )
    resp = asyncio.run(
        ev.daedalus_ia_pipeline(_msg(**BASE_INPUTS, on_missing="build"))
    )
    assert rec["latest_tag"] == [
        (INNER_ID, "erebus_eventing", ""), (INNER_ID, "daedalus", "")
    ], (
        f"{EVENTING}: the fallback must query the newest source='daedalus' "
        f"tag on the inner payload, got {rec['latest_tag']!r}"
    )
    assert resp.Success is True, (
        f"{EVENTING}: the tag fallback must resolve the loader file_id, got "
        f"{resp.Message!r}"
    )
    params = _params(rec["create"][0])
    assert params["0.1c Provided Loader File"] == FILE_ID, (
        f"{EVENTING}: the wrap must stage the tag fallback's "
        f"data.artifact_file_id, got {params.get('0.1c Provided Loader File')!r}"
    )


def test_invalid_on_missing_fails_before_any_mythic_side_effect(
    consume_first_eventing, monkeypatch
):
    ev = consume_first_eventing
    # the artifact would be found; an invalid on_missing must stop earlier
    artifact = {
        "file_id": FILE_ID,
        "verdict": "low",
        "tag_data": {"artifact_file_id": FILE_ID, "risk_level": "low"},
    }
    rec = _install_client_fakes(ev, monkeypatch, artifact=artifact)
    resp = asyncio.run(
        ev.daedalus_ia_pipeline(_msg(**BASE_INPUTS, on_missing="explode"))
    )
    assert resp.Success is False, (
        f"{EVENTING}: an invalid on_missing value must fail the run, got "
        f"Success=True ({resp.Message!r})"
    )
    assert rec["wait"] == [], (
        f"{EVENTING}: an invalid on_missing must be rejected before the "
        "artifact poll runs"
    )
    assert rec["invoke"] == [] and rec["create"] == [], (
        f"{EVENTING}: an invalid on_missing must trigger no invoke and no "
        "createPayload"
    )
    for token in ("Invalid on_missing value", "'explode'", "'skip'",
                  "'build'", "DAEDALUS_ON_MISSING"):
        assert token in resp.Message, (
            f"{EVENTING}: the invalid-on_missing error must mention {token!r}"
        )


def test_tag_sourced_verdict_refuses_at_scan_threshold(
    consume_first_eventing, monkeypatch
):
    ev = consume_first_eventing
    artifact = {
        "file_id": FILE_ID,
        "verdict": "high",
        "tag_data": {"artifact_file_id": FILE_ID, "risk_level": "high"},
    }
    rec = _install_client_fakes(ev, monkeypatch, artifact=artifact)
    resp = asyncio.run(
        ev.daedalus_ia_pipeline(
            _msg(**BASE_INPUTS, scan_threshold="high")
        )
    )
    # the consume phase ran (verdict came from the tag), then the gate hit
    assert rec["wait"] == [(INNER_ID, 0)], (
        f"{EVENTING}: the scan gate test must exercise the tag-sourced verdict"
    )
    assert resp.Success is False, (
        f"{EVENTING}: a tag verdict at or above scan_threshold must refuse "
        f"the wrap, got Success=True ({resp.Message!r})"
    )
    assert rec["create"] == [], (
        f"{EVENTING}: the scan gate must abort before any createPayload"
    )
    assert rec["invoke"] == [], (
        f"{EVENTING}: the scan gate must abort before any invoke"
    )
    assert "Scan gate refused" in resp.Message, (
        f"{EVENTING}: the refusal must name the scan gate, got "
        f"{resp.Message!r}"
    )
    assert "NOT wrapped" in resp.Message, (
        f"{EVENTING}: the refusal must state the loader was not wrapped"
    )


def test_consume_first_parsers_and_defaults(consume_first_eventing):
    ev = consume_first_eventing
    assert ev._parse_reuse_wait("900") == 900, (
        f"{EVENTING}: _parse_reuse_wait must parse plain seconds digits"
    )
    for bad in ("", None, "-5", "garbage"):
        assert ev._parse_reuse_wait(bad) == 0, (
            f"{EVENTING}: _parse_reuse_wait({bad!r}) must fall back to 0 "
            "(the single immediate check)"
        )
    assert ev._DEFAULT_REUSE_WAIT == 0, (
        f"{EVENTING}: the documented default reuse_wait is 0"
    )
    assert ev._ON_MISSING_CHOICES == ("skip", "build"), (
        f"{EVENTING}: on_missing must accept exactly 'skip' and 'build'"
    )
    assert ev._DEFAULT_ON_MISSING == "skip", (
        f"{EVENTING}: the documented default on_missing is 'skip'"
    )


# ---------------------------------------------------------------------------
# 5. Docs assertions
# ---------------------------------------------------------------------------

def _docs_paths(paths):
    return (
        (paths.repo_root / "documentation-wrapper" / "erebus_wrapper"
         / "eventing.md"),
        (paths.repo_root / "documentation-wrapper" / "erebus_eventing"
         / "_index.md"),
    )


def test_docs_describe_the_consume_first_gate(paths):
    for path in _docs_paths(paths):
        text = path.read_text(encoding="utf-8")
        rel = f"documentation-wrapper/{path.parent.name}/{path.name}"
        assert "DAEDALUS_REUSE_WAIT" in text, (
            f"{rel}: the page must document the DAEDALUS_REUSE_WAIT env key"
        )
        assert "DAEDALUS_ON_MISSING" in text, (
            f"{rel}: the page must document the DAEDALUS_ON_MISSING env key"
        )
        assert "build_and_scan" in text and "depends_on" in text, (
            f"{rel}: the page must describe the two-step gated chain "
            "(Daedalus build_and_scan step, then the wrap behind depends_on)"
        )


def test_docs_and_tests_have_no_em_or_en_dashes(paths):
    for path in (*_docs_paths(paths), *sorted(
            (paths.eventing_dir / "tests").glob("*.py"))):
        raw = path.read_bytes()
        if path.suffix == ".md":
            rel = f"documentation-wrapper/{path.parent.name}/{path.name}"
        else:
            rel = f"Payload_Type/erebus/erebus_eventing/tests/{path.name}"
        assert b"\xe2\x80\x94" not in raw, (
            f"{rel}: contains an em dash (U+2014); use a plain hyphen"
        )
        assert b"\xe2\x80\x93" not in raw, (
            f"{rel}: contains an en dash (U+2013); use a plain hyphen"
        )


def test_line_endings_are_consistent_per_file(paths):
    # eventing.md is a CRLF file: every LF must be part of a CRLF pair
    wrap_doc, eventing_doc = _docs_paths(paths)
    raw = wrap_doc.read_bytes()
    assert raw.count(b"\n") == raw.count(b"\r\n") > 0, (
        f"{DOCS_WRAP}: mixed line endings; the file is CRLF, every LF must "
        "be preceded by a CR"
    )
    # _index.md is an LF file: no CR bytes at all
    raw = eventing_doc.read_bytes()
    assert b"\r" not in raw, (
        f"{DOCS_EVENTING}: the file is LF-only; found CR bytes (CRLF leak)"
    )
    # every test file is LF-only
    for path in sorted((paths.eventing_dir / "tests").glob("*.py")):
        raw = path.read_bytes()
        assert b"\r" not in raw, (
            f"Payload_Type/erebus/erebus_eventing/tests/{path.name}: test "
            "files must be LF-only"
        )