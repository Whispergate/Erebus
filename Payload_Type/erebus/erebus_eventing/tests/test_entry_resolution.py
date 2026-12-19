"""T1 checks for the Phase 3 formats-entry resolution (eventing.py).

Two layers:

1. Text assertions on eventing.py source (the suite stays static: the real
   mythic_container is never imported). They pin the frozen PLAN.md PHASE 3
   contract: the shared _resolve_entry helper is used by BOTH wrap_payload
   and daedalus_ia_pipeline, entries honor the 'container' and
   'outer_transport' keys, unknown aliases error only that entry while
   naming the valid aliases, and the source merge order reads
   preset < container overlay < outer_transport < global OVERRIDES < entry
   overrides < daedalus provided-loader params (last).

2. A pure-python unit layer for the merge semantics: eventing.py is loaded
   with STUB mythic_container modules injected into sys.modules (fresh
   types.ModuleType objects, never the real package), so _resolve_entry can
   be exercised directly against the real presets.py data with no Docker,
   no Mythic, and no mythic_container dependency.
"""

import importlib.util
import re
import sys
import types

import pytest

EVENTING = "Payload_Type/erebus/erebus_eventing/eventing.py"


def _src(paths) -> str:
    return paths.eventing_py.read_bytes().decode("utf-8")


def _slice(src: str, marker: str, end_marker: str, what: str) -> str:
    start = src.find(marker)
    assert start != -1, f"{EVENTING}: no {what!r} marker ({marker!r}) found"
    end = src.find(end_marker, start)
    assert end != -1, f"{EVENTING}: {what!r} body is unterminated"
    return src[start:end]


def _resolve_entry_body(src: str) -> str:
    return _slice(src, "def _resolve_entry", "# ---", "_resolve_entry")


def _wrap_body(src: str) -> str:
    return _slice(
        src, "async def wrap_payload", "async def daedalus_ia_pipeline",
        "wrap_payload",
    )


def _daedalus_body(src: str) -> str:
    return _slice(
        src, "async def daedalus_ia_pipeline", "_IMPORT_MUTATION",
        "daedalus_ia_pipeline",
    )


# ---------------------------------------------------------------------------
# Text assertions: shared helper, entry keys, error paths, merge order
# ---------------------------------------------------------------------------


def test_resolve_entry_helper_is_defined(paths):
    src = _src(paths)
    assert re.search(r"^def\s+_resolve_entry\s*\(", src, re.M), (
        f"{EVENTING}: no module-level 'def _resolve_entry(...)' helper; the "
        "Phase 3 entry resolution must be shared, not per-caller"
    )


def test_resolve_entry_used_by_both_custom_functions(paths):
    src = _src(paths)
    callers = (
        ("wrap_payload", _wrap_body(src)),
        ("daedalus_ia_pipeline", _daedalus_body(src)),
    )
    for name, body in callers:
        assert re.search(
            r"=\s*_resolve_entry\(\s*entry\s*,\s*global_overrides\s*\)", body
        ), (
            f"{EVENTING}: {name} must resolve every formats entry through "
            "the shared '_resolve_entry(entry, global_overrides)' helper"
        )


def test_entry_keys_cover_container_and_outer_transport(paths):
    src = _src(paths)
    m = re.search(r"_ENTRY_KEYS\s*=\s*\{(.*?)\}", src, re.S)
    assert m, (
        f"{EVENTING}: no _ENTRY_KEYS set defining the known formats-entry keys"
    )
    keys = set(re.findall(r"[\"']([^\"']+)[\"']", m.group(1)))
    assert keys == {
        "preset", "filename", "overrides", "container", "outer_transport",
    }, (
        f"{EVENTING}: _ENTRY_KEYS must be exactly preset/filename/overrides/"
        f"container/outer_transport, got {sorted(keys)}"
    )


def test_container_and_outer_transport_honored_in_resolve_entry(paths):
    body = _resolve_entry_body(_src(paths))
    assert re.search(r"entry\.get\(\s*[\"']container[\"']", body), (
        f"{EVENTING}: _resolve_entry must honor the entry 'container' key"
    )
    assert re.search(r"entry\.get\(\s*[\"']outer_transport[\"']", body), (
        f"{EVENTING}: _resolve_entry must honor the entry 'outer_transport' key"
    )
    assert "presets.CONTAINERS" in body, (
        f"{EVENTING}: _resolve_entry must look container aliases up in "
        "presets.CONTAINERS"
    )
    assert "presets.OUTER_TRANSPORT" in body, (
        f"{EVENTING}: _resolve_entry must look outer_transport aliases up in "
        "presets.OUTER_TRANSPORT"
    )
    # the container overlay is merged INTO the preset params
    assert re.search(r"merged\.update\(\s*overlay\s*\)", body), (
        f"{EVENTING}: the container overlay must be merged over the preset "
        "params via merged.update(overlay)"
    )
    # the outer transport is pinned as a build parameter
    assert re.search(
        r"merged\[[\"']3\.0T Outer Transport[\"']\]\s*=\s*choice", body
    ), (
        f"{EVENTING}: _resolve_entry must pin the resolved alias into "
        "'3.0T Outer Transport'"
    )


def test_unknown_alias_errors_name_valid_aliases_and_fail_per_entry(paths):
    src = _src(paths)
    body = _resolve_entry_body(src)
    # the error paths name the valid aliases (sorted), so operators can fix
    # the workflow without reading presets.py.
    assert "unknown container alias" in body, (
        f"{EVENTING}: _resolve_entry must error unknown container aliases "
        "with an 'unknown container alias' message"
    )
    assert "unknown outer_transport alias" in body, (
        f"{EVENTING}: _resolve_entry must error unknown outer_transport "
        "aliases with an 'unknown outer_transport alias' message"
    )
    assert re.search(r"sorted\(\s*presets\.CONTAINERS\s*\)", body), (
        f"{EVENTING}: the unknown-container error must list the valid "
        "aliases (sorted(presets.CONTAINERS))"
    )
    assert re.search(r"sorted\(\s*presets\.OUTER_TRANSPORT\s*\)", body), (
        f"{EVENTING}: the unknown-outer_transport error must list the valid "
        "aliases (sorted(presets.OUTER_TRANSPORT))"
    )
    # per-entry failure: the error returns no merged params and the CALLER
    # continues with the remaining entries.
    for name, caller in (
        ("wrap_payload", _wrap_body(src)),
        ("daedalus_ia_pipeline", _daedalus_body(src)),
    ):
        assert re.search(
            r"if\s+error\s+is\s+not\s+None\s*:\s*lines\.append\(\s*error"
            r"\s*\)\s*continue",
            caller,
        ), (
            f"{EVENTING}: {name} must log the per-entry error and continue "
            "with the remaining formats entries"
        )


def test_unknown_entry_keys_ignored_with_log_note(paths):
    body = _resolve_entry_body(_src(paths))
    assert re.search(
        r"Ignoring unknown formats-entry keys", body
    ), (
        f"{EVENTING}: _resolve_entry must log (not error) unknown "
        "formats-entry keys"
    )


def test_merge_order_in_resolve_entry_source(paths):
    """PLAN.md frozen contract: the source must merge in the order
    preset < container overlay < outer_transport < global OVERRIDES <
    entry overrides (the daedalus provided-loader injection lands last,
    after _resolve_entry returns)."""
    body = _resolve_entry_body(_src(paths))
    markers = [
        ("preset base copy", "merged = dict(preset_params)"),
        ("container overlay merge", "merged.update(overlay)"),
        ("outer transport pin", 'merged["3.0T Outer Transport"] = choice'),
        ("global overrides merge", "merged.update(global_overrides)"),
        ("entry overrides merge", "merged.update(entry_overrides)"),
    ]
    positions = {}
    for what, needle in markers:
        pos = body.find(needle)
        assert pos != -1, (
            f"{EVENTING}: _resolve_entry must contain the {what!r} merge "
            f"step ({needle!r}) in source"
        )
        positions[what] = pos
    order = [what for what, _ in markers]
    for earlier, later in zip(order, order[1:]):
        assert positions[earlier] < positions[later], (
            f"{EVENTING}: merge order broken: the {earlier!r} step must "
            f"come before the {later!r} step in _resolve_entry"
        )


def test_daedalus_loader_params_applied_after_resolve_entry(paths):
    """The provided-loader seam params are injected AFTER _resolve_entry,
    so they win over every other layer (last)."""
    body = _daedalus_body(_src(paths))
    resolve = re.search(r"=\s*_resolve_entry\(", body)
    assert resolve, (
        f"{EVENTING}: daedalus_ia_pipeline has no _resolve_entry call"
    )
    source = re.search(r"merged\[_LOADER_SOURCE_PARAM\]\s*=", body)
    file_param = re.search(r"merged\[_LOADER_FILE_PARAM\]\s*=", body)
    assert source and file_param, (
        f"{EVENTING}: daedalus_ia_pipeline must inject both loader seam "
        "params (merged[_LOADER_SOURCE_PARAM] / merged[_LOADER_FILE_PARAM])"
    )
    assert resolve.start() < source.start() < file_param.start(), (
        f"{EVENTING}: the provided-loader params must be applied AFTER "
        "_resolve_entry (they win over preset/container/transport/global/"
        "entry layers)"
    )


# ---------------------------------------------------------------------------
# Pure-python merge semantics: eventing.py loaded with stub containers.
# ---------------------------------------------------------------------------


class _Stub:
    """Accepts any constructor args (Eventing base, message/response types)."""

    def __init__(self, *args, **kwargs):
        pass


def _load_eventing_with_stubs(paths):
    """Load eventing.py by path with stub mythic_container modules.

    Only types.ModuleType stubs are injected into sys.modules; the real
    mythic_container package is never imported (bare-host suite). presets is
    the real stdlib-only presets.py, so _resolve_entry is exercised against
    the real PRESETS/CONTAINERS/OUTER_TRANSPORT data.
    """
    stub_names = [
        "mythic_container",
        "mythic_container.EventingBase",
        "mythic_container.SharedClasses",
        "erebus_eventing",
        "erebus_eventing.mythic_client",
        "erebus_eventing.presets",
        "erebus_eventing.eventing_under_test",
    ]
    saved = {name: sys.modules.get(name) for name in stub_names}

    eventing_base = types.ModuleType("mythic_container.EventingBase")
    eventing_base.Eventing = type("Eventing", (), {})
    eventing_base.CustomFunctionDefinition = _Stub
    eventing_base.NewCustomEventingMessage = _Stub
    eventing_base.NewCustomEventingMessageResponse = _Stub
    eventing_base.ConditionalCheckDefinition = _Stub
    eventing_base.ConditionalCheckEventingMessage = _Stub
    eventing_base.ConditionalCheckEventingMessageResponse = _Stub

    shared = types.ModuleType("mythic_container.SharedClasses")
    shared.ContainerOnStartMessage = _Stub
    shared.ContainerOnStartMessageResponse = _Stub

    container = types.ModuleType("mythic_container")
    container.EventingBase = eventing_base
    container.SharedClasses = shared

    presets_spec = importlib.util.spec_from_file_location(
        "erebus_eventing.presets", paths.presets_py
    )
    assert presets_spec is not None and presets_spec.loader is not None, (
        f"{EVENTING}: could not create a module spec for {paths.presets_py}"
    )
    presets_mod = importlib.util.module_from_spec(presets_spec)
    presets_spec.loader.exec_module(presets_mod)

    client_mod = types.ModuleType("erebus_eventing.mythic_client")

    pkg = types.ModuleType("erebus_eventing")
    pkg.mythic_client = client_mod
    pkg.presets = presets_mod

    eventing_spec = importlib.util.spec_from_file_location(
        "erebus_eventing.eventing_under_test", paths.eventing_py
    )
    assert eventing_spec is not None and eventing_spec.loader is not None, (
        f"{EVENTING}: could not create a module spec for {paths.eventing_py}"
    )
    eventing_mod = importlib.util.module_from_spec(eventing_spec)

    sys.modules["mythic_container"] = container
    sys.modules["mythic_container.EventingBase"] = eventing_base
    sys.modules["mythic_container.SharedClasses"] = shared
    sys.modules["erebus_eventing"] = pkg
    sys.modules["erebus_eventing.mythic_client"] = client_mod
    sys.modules["erebus_eventing.presets"] = presets_mod
    try:
        eventing_spec.loader.exec_module(eventing_mod)
    finally:
        # restore sys.modules: no stub leaks past this loader
        for name, mod in saved.items():
            if mod is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = mod
    return eventing_mod


@pytest.fixture(scope="session")
def eventing_module(paths):
    return _load_eventing_with_stubs(paths)


def test_resolve_entry_merges_in_documented_order(eventing_module):
    ev = eventing_module
    preset_name, merged, filename, error = ev._resolve_entry(
        {
            "preset": "hta",
            "container": "7z",
            "outer_transport": "iso",
            "overrides": {"3.2 Archive Password": "s3cret"},
        },
        {
            "0.9b Trigger Command": "GLOBAL CMD",
            "3.1 Compression Level": "5",
        },
    )
    assert error is None, f"{EVENTING}: hta + 7z + iso entry failed: {error}"
    assert merged is not None
    # preset layer: the trigger and the base chain survive untouched
    # (Phase 4: no '0.0 Target OS' key anymore; OS is v4-native)
    assert merged["0.9 Trigger Type"] == "HTA"
    assert merged["0.0 Main Payload Type"] == "Loader"
    # container overlay beats the preset's own container default (Zip)
    assert merged["3.0 Container Type"] == "7z"
    assert merged["3.2 Archive Password"] != ""  # overlay set it, then...
    # outer transport pinned from the alias table
    assert merged["3.0T Outer Transport"] == "ISO"
    # global overrides beat preset AND container overlay params
    assert merged["3.1 Compression Level"] == "5"
    assert merged["0.9b Trigger Command"] == "GLOBAL CMD"
    # entry overrides beat global overrides
    assert merged["3.2 Archive Password"] == "s3cret"


def test_resolve_entry_container_overlay_beats_preset_container(eventing_module):
    ev = eventing_module
    preset_name, merged, filename, error = ev._resolve_entry(
        {"preset": "lnk", "container": "iso"}, {}
    )
    assert error is None
    assert merged["3.0 Container Type"] == "ISO", (
        f"{EVENTING}: the lnk preset pins Zip as its container; the iso "
        "overlay must win"
    )
    assert merged["4.0 ISO Volume ID"] == "EREBUS"
    assert merged["4.1 ISO enable Autorun"] is False


def test_resolve_entry_without_container_keeps_preset_default(eventing_module):
    ev = eventing_module
    _, merged, _, error = ev._resolve_entry({"preset": "bat"}, {})
    assert error is None
    assert merged["3.0 Container Type"] == "Zip"
    assert "3.0T Outer Transport" not in merged, (
        f"{EVENTING}: omitting the outer_transport entry key must mean no "
        "outer transport (the builder default 'None')"
    )


def test_resolve_entry_filename_precedence(eventing_module):
    ev = eventing_module
    # 1. the entry 'filename' key wins
    _, _, filename, error = ev._resolve_entry(
        {"preset": "hta", "filename": "custom.hta"}, {}
    )
    assert error is None and filename == "custom.hta"
    # 2. otherwise PRESET_FILENAMES supplies the default
    _, _, filename, error = ev._resolve_entry({"preset": "hta"}, {})
    assert error is None
    assert filename == ev.presets.PRESET_FILENAMES["hta"] == "setup.hta"


def test_resolve_entry_merged_is_a_fresh_copy(eventing_module):
    ev = eventing_module
    _, merged, _, error = ev._resolve_entry({"preset": "hta"}, {})
    assert error is None
    # Phase 4: '0.0 Target OS' is gone from every preset, so the fresh-copy
    # probe mutates a surviving key ('0.9 Trigger Type') instead.
    merged["0.9 Trigger Type"] = "MUTATED"
    assert ev.presets.PRESETS["hta"]["0.9 Trigger Type"] == "HTA", (
        f"{EVENTING}: _resolve_entry must return a fresh copy; mutating the "
        "merged dict leaked into presets.PRESETS"
    )


def test_resolve_entry_unknown_container_errors_entry_only(eventing_module):
    ev = eventing_module
    name, merged, filename, error = ev._resolve_entry(
        {"preset": "hta", "container": "cab"}, {}
    )
    assert error is not None, (
        f"{EVENTING}: an unknown container alias must error the entry"
    )
    assert "unknown container alias" in error
    for alias in sorted(ev.presets.CONTAINERS):
        assert alias in error, (
            f"{EVENTING}: the unknown-container error must name the valid "
            f"alias {alias!r}"
        )
    assert merged is None and filename is None
    # other entries are unaffected
    _, ok_merged, _, ok_error = ev._resolve_entry({"preset": "hta"}, {})
    assert ok_error is None and ok_merged is not None


def test_resolve_entry_unknown_outer_transport_errors_entry_only(eventing_module):
    ev = eventing_module
    name, merged, filename, error = ev._resolve_entry(
        {"preset": "hta", "outer_transport": "rar"}, {}
    )
    assert error is not None
    assert "unknown outer_transport alias" in error
    for alias in sorted(ev.presets.OUTER_TRANSPORT):
        assert alias in error, (
            f"{EVENTING}: the unknown-outer_transport error must name the "
            f"valid alias {alias!r}"
        )
    assert merged is None
    _, ok_merged, _, ok_error = ev._resolve_entry(
        {"preset": "hta", "outer_transport": "vhd"}, {}
    )
    assert ok_error is None and ok_merged["3.0T Outer Transport"] == "VHD"


def test_resolve_entry_unknown_preset_errors_entry_only(eventing_module):
    ev = eventing_module
    name, merged, filename, error = ev._resolve_entry(
        {"preset": "definitely_not_a_preset"}, {}
    )
    assert error is not None and "unknown preset" in error
    assert merged is None
    # and a known preset still resolves afterwards
    _, ok_merged, _, ok_error = ev._resolve_entry({"preset": "iso"}, {})
    assert ok_error is None and ok_merged["3.0 Container Type"] == "ISO"


def test_resolve_entry_unknown_keys_are_ignored(eventing_module):
    ev = eventing_module
    _, merged, filename, error = ev._resolve_entry(
        {"preset": "hta", "totally_bogus": {"nope": 1}}, {}
    )
    assert error is None, (
        f"{EVENTING}: unknown formats-entry keys must be ignored (logged), "
        f"not errored: {error}"
    )
    assert merged is not None and "totally_bogus" not in merged


def test_resolve_entry_malformed_entry_errors(eventing_module):
    ev = eventing_module
    name, merged, filename, error = ev._resolve_entry("hta", {})
    assert error is not None and "malformed formats entry" in error
    assert merged is None