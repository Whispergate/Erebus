"""T1 v4.0-native OS selection checks (PLAN.md 'PHASE 4: v4.0 compliance +
native OS selection', frozen contract).

Phase 4 deletes the old '0.0 Target OS' BuildParameter and moves OS
selection to the Mythic v4 native seams:

- OS-specific parameters gate via supported_os=[SupportedOS.X]
  (49 params: 26 Windows + 12 Linux + 11 MacOS).
- build() reads the OS from the build message via self.selected_os
  (read sites guarded by the 'selected_os missing from build message'
  check right after the preflight tool check).
- macOS comparisons use the native spelling 'MacOS', never a quoted
  'macOS' literal.
- The old '0.0 Target OS' parameter, its hide_conditions, its preset keys
  and its doc references are all gone; wrapper_payload_requirements keeps
  its 14 entries with every '0.0 Target OS' when-entry removed.

Note on the Windows count: the Phase 4 plan text says '33 Windows params',
but 33 + 12 + 11 = 56, not the 49 total the same plan pins. The shipped
builder.py gates 26 Windows params, and 26 + 12 + 11 = 49. These tests
assert the shipped matrix.

Everything here text-parses builder.py (CRLF; quoted literals never span
lines) or reads presets.py/docs files directly. builder.py stays the
authority: if the v4 seam moves, these tests fail and the eventing pipeline
must follow.
"""

import re

BUILDER = "Payload_Type/erebus/erebus_wrapper/erebus/builder.py"
PRESETS = "Payload_Type/erebus/erebus_eventing/presets.py"

# The 49 supported_os-gated params split per OS as shipped (see module
# docstring for why this is 26/12/11 and not 33/12/11).
EXPECTED_SUPPORTED_OS_COUNTS = {"Windows": 26, "Linux": 12, "MacOS": 11}
EXPECTED_SUPPORTED_OS_TOTAL = 49

# Spot checks: the per-OS trigger params gate on their own OS.
EXPECTED_SPOT_GATES = {
    "0.9 Trigger Type": "SupportedOS.Windows",
    "0.1-L Linux Loader Type": "SupportedOS.Linux",
    "0.9-M macOS Trigger Type": "SupportedOS.MacOS",
}

# Cross-platform params must carry NO supported_os gate.
EXPECTED_UNGATED_CROSS_PLATFORM = (
    "0.0g Build All Configurations",
    "0.0a Enable Custom Shellcode",
    "0.13 Decoy File Inclusion",
    "3.0 Container Type",
)

# Docs that must no longer reference '0.0 Target OS' (Phase 4 de-references
# it in favor of the v4-native OS selection). Labels are repo-relative so
# failure messages name the file.
TARGET_OS_FREE_DOCS = {
    "documentation-wrapper/erebus_wrapper/development.md": (
        "development.md", "erebus_wrapper"),
    "documentation-wrapper/erebus_wrapper/_index.md": (
        "_index.md", "erebus_wrapper"),
    "documentation-wrapper/erebus_wrapper/plugins.md": (
        "plugins.md", "erebus_wrapper"),
    "documentation-wrapper/erebus_wrapper/eventing.md": (
        "eventing.md", "erebus_wrapper"),
    "documentation-wrapper/erebus_eventing/_index.md": (
        "_index.md", "erebus_eventing"),
}

_BLOCK_RE = re.compile(
    r'BuildParameter\(\s*name\s*=\s*"([^"]+)",\s*(.*?)(?=\s*BuildParameter\(\s*name\s*=|\Z)',
    re.S,
)
_SUPPORTED_OS_RE = re.compile(r"supported_os\s*=\s*\[([^\]]*)\]", re.S)


def _supported_os_gates(src: str) -> dict:
    """Map every BuildParameter name to its supported_os member list
    (None when the parameter carries no supported_os gate)."""
    gates: dict = {}
    for m in _BLOCK_RE.finditer(src):
        name, body = m.group(1), m.group(2)
        so = _SUPPORTED_OS_RE.findall(body)
        if not so:
            gates[name] = None
        else:
            members = []
            for inner in so:
                members.extend("SupportedOS." + mem for mem in re.findall(r"SupportedOS\.(\w+)", inner))
            gates[name] = members
    return gates


def test_target_os_parameter_is_fully_gone(builder_params, builder_source):
    assert "0.0 Target OS" not in builder_params, (
        f"{BUILDER}: the deleted '0.0 Target OS' BuildParameter still "
        "parses as a parameter; v4-native OS selection must not resurrect it"
    )
    assert "0.0 Target OS" not in builder_source, (
        f"{BUILDER}: builder.py still references '0.0 Target OS' "
        "(the Phase 4 deletion must remove every reference)"
    )


def test_selected_os_reads_and_build_guard(builder_source):
    src = builder_source
    reads = len(re.findall(r"self\.selected_os", src))
    assert 5 <= reads <= 6, (
        f"{BUILDER}: expected 5-6 self.selected_os read sites "
        "(the runtime OS reads plus the build() guard), found {reads}"
    )
    guard = src.find("selected_os missing from build message")
    assert guard != -1, (
        f"{BUILDER}: the build() guard "
        "'selected_os missing from build message' is missing"
    )
    assert re.search(
        r'build_message\s*=\s*"selected_os missing from build message"', src
    ), (
        f"{BUILDER}: the selected_os guard must set response.build_message"
    )
    # the guard sits right after the preflight tool check
    preflight = src.find("Missing build tools")
    assert preflight != -1, (
        f"{BUILDER}: the preflight tool check "
        "('Missing build tools') is missing"
    )
    assert 0 < guard - preflight <= 2000, (
        f"{BUILDER}: the selected_os guard must sit right after the "
        f"preflight tool check (offset {guard - preflight} chars, "
        "expected <= 2000)"
    )


def test_no_old_spelling_macos_literals(builder_source):
    # 'MacOS' is the native spelling; a quoted "macOS"/'macOS' literal
    # would be an old-spelling comparison left behind. Param NAMES like
    # '0.9-M macOS Trigger Type' legitimately contain macOS and are fine;
    # only quoted comparison literals are banned here.
    assert '"macOS"' not in builder_source, (
        f"{BUILDER}: a quoted \"macOS\" literal survived; macOS "
        "comparisons must use the native spelling 'MacOS'"
    )
    assert "'macOS'" not in builder_source, (
        f"{BUILDER}: a quoted 'macOS' literal survived; macOS "
        "comparisons must use the native spelling 'MacOS'"
    )


def test_supported_os_gating_counts(builder_source):
    gates = _supported_os_gates(builder_source)
    gated = {name: members for name, members in gates.items() if members}
    for name, members in gated.items():
        assert len(members) == 1, (
            f"{BUILDER}: BuildParameter {name!r} carries a multi-OS "
            f"supported_os list {members}; Phase 4 gates are single-OS"
        )
    counts = {"Windows": 0, "Linux": 0, "MacOS": 0}
    for members in gated.values():
        counts[members[0].split(".", 1)[1]] += 1
    assert counts == EXPECTED_SUPPORTED_OS_COUNTS, (
        f"{BUILDER}: supported_os gating counts drifted from the shipped "
        f"Phase 4 matrix; expected {EXPECTED_SUPPORTED_OS_COUNTS}, "
        f"got {counts}"
    )
    assert len(gated) == EXPECTED_SUPPORTED_OS_TOTAL, (
        f"{BUILDER}: expected {EXPECTED_SUPPORTED_OS_TOTAL} params gated "
        f"via supported_os, got {len(gated)}"
    )


def test_supported_os_spot_gates(builder_source):
    gates = _supported_os_gates(builder_source)
    for name, os_member in EXPECTED_SPOT_GATES.items():
        assert gates.get(name) == [os_member], (
            f"{BUILDER}: {name!r} must gate on supported_os=[{os_member}], "
            f"got {gates.get(name)!r}"
        )
    for name in EXPECTED_UNGATED_CROSS_PLATFORM:
        assert gates.get(name) is None, (
            f"{BUILDER}: cross-platform parameter {name!r} must carry NO "
            f"supported_os gate, got {gates.get(name)!r}"
        )


def test_no_target_os_hide_conditions(builder_source):
    blocks = re.findall(r"hide_conditions\s*=\s*\[(.*?)\]", builder_source, re.S)
    assert blocks, (
        f"{BUILDER}: every hide_conditions block disappeared; Phase 4 only "
        "removes the '0.0 Target OS' conditions, the other co-resident "
        "conditions stay"
    )
    for i, block in enumerate(blocks, 1):
        assert "Target OS" not in block, (
            f"{BUILDER}: hide_conditions block #{i} still references the "
            "deleted '0.0 Target OS' parameter: "
            f"{block.strip()[:200]!r}"
        )


def test_wrapper_payload_requirements_v4(builder_source):
    src = builder_source
    start = src.find("wrapper_payload_requirements = [")
    assert start != -1, (
        f"{BUILDER}: the wrapper_payload_requirements block is missing"
    )
    end = src.find("\n    ]", start)
    assert end != -1, (
        f"{BUILDER}: the wrapper_payload_requirements block is unterminated"
    )
    req = src[start:end]
    entries = len(re.findall(r"WrapperPayloadRequirement\(", req))
    assert entries == 14, (
        f"{BUILDER}: wrapper_payload_requirements must stay at the 14 v1 "
        f"entries, parsed {entries}"
    )
    assert '"0.0 Target OS"' not in req, (
        f"{BUILDER}: wrapper_payload_requirements still carries a "
        "'0.0 Target OS' when-entry; Phase 4 removes every one"
    )
    for os_member in ("SupportedOS.Windows", "SupportedOS.Linux", "SupportedOS.MacOS"):
        assert f"os={os_member}" in req, (
            f"{BUILDER}: the wrapper_payload_requirements requires= "
            f"blocks lost their {os_member} entry"
        )


def test_presets_have_no_target_os_key(presets_module):
    for key, params in presets_module.PRESETS.items():
        assert "0.0 Target OS" not in params, (
            f"{PRESETS}: preset {key!r} still carries the deleted "
            "'0.0 Target OS' key (v4-native OS selection owns the OS now)"
        )


def test_no_target_os_in_presets_and_docs(paths):
    files = {PRESETS: paths.presets_py}
    for label, (fname, subdir) in TARGET_OS_FREE_DOCS.items():
        files[label] = (
            paths.repo_root / "documentation-wrapper" / subdir / fname
        )
    for label, path in files.items():
        assert path.is_file(), (
            f"{label}: expected file missing at {path} (renamed or moved?)"
        )
        text = path.read_bytes().decode("utf-8")
        assert "0.0 Target OS" not in text, (
            f"{label}: still references '0.0 Target OS'; Phase 4 "
            "de-references it in favor of the v4-native OS selection"
        )