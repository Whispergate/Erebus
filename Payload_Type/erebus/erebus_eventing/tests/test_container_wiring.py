"""T1 container wiring checks: main.py imports both packages before
start_and_run_forever, requirements.txt carries the full dependency set, and
every new file is LF-only (docker cp / CRLF hygiene per PLAN.md).
"""

import re
from pathlib import Path

MAIN = "Payload_Type/erebus/main.py"
REQUIREMENTS = "Payload_Type/erebus/requirements.txt"

# The 21 original erebus_wrapper dependencies (mythic-container pinned).
ORIGINAL_DEPS = [
    "mythic-container==0.7.0rc9",
    "argparse",
    "pycryptodome",
    "cryptography",
    "pyfiglet",
    "rich",
    "py7zr",
    "pylnk3",
    "pypdf2",
    "pefile",
    "lznt1",
    "jinja2",
    "pycdlib",
    "ms-ovba-compression",
    "olefile",
    "openpyxl",
    "python-docx",
    "xlsxwriter",
    "Pillow",
    "cairosvg",
    "qrcode[pil]",
]


def test_main_imports_both_packages_then_runs(paths):
    src = paths.main_py.read_bytes().decode("utf-8")
    builder = re.search(r"^import\s+erebus_wrapper\.erebus\.builder", src, re.M)
    assert builder, (
        f"{MAIN}: missing 'import erebus_wrapper.erebus.builder' (the wrapper "
        "payload type must stay registered)"
    )
    eventing = re.search(r"^import\s+erebus_eventing\b", src, re.M)
    assert eventing, (
        f"{MAIN}: missing 'import erebus_eventing' (registers "
        "ErebusEventing)"
    )
    run = re.search(r"mythic_container\.mythic_service\.start_and_run_forever\(\)", src)
    assert run, (
        f"{MAIN}: missing 'mythic_container.mythic_service."
        "start_and_run_forever()' call"
    )
    assert builder.start() < run.start() and eventing.start() < run.start(), (
        f"{MAIN}: both package imports must run before "
        "start_and_run_forever() or nothing registers"
    )


def test_requirements_carry_original_deps_plus_httpx_pyyaml(paths):
    lines = [
        ln.strip()
        for ln in paths.requirements_txt.read_bytes().decode("utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    for dep in ORIGINAL_DEPS:
        assert dep in lines or (
            dep.split("==")[0] == dep and dep in [ln.split("==")[0] for ln in lines]
        ), (
            f"{REQUIREMENTS}: original dependency {dep!r} dropped from the "
            "eventing container requirements"
        )
    for dep in ("httpx", "pyyaml"):
        assert dep in [ln.split("==")[0] for ln in lines], (
            f"{REQUIREMENTS}: eventing needs {dep} (GraphQL client / YAML "
            "workflow parsing)"
        )
    # container pin must stay on the v4 SDK line
    assert any(
        ln.startswith("mythic-container==") for ln in lines
    ), f"{REQUIREMENTS}: mythic-container version pin lost"


def _lf_targets(paths):
    targets = [paths.main_py, paths.requirements_txt]
    for p in sorted(paths.eventing_dir.rglob("*")):
        if p.suffix in {".py", ".yaml", ".txt"} and p.is_file():
            targets.append(p)
    return targets


def test_all_eventing_files_are_lf_only(paths):
    targets = _lf_targets(paths)
    assert len(targets) >= 10, (
        "test setup found too few files; the LF sweep must cover eventing.py, "
        "mythic_client.py, presets.py, __init__.py, both workflows, the tests, "
        "main.py and requirements.txt"
    )
    for p in targets:
        data = p.read_bytes()
        assert b"\r" not in data, (
            f"{p.relative_to(paths.repo_root)}: contains CR bytes; every new "
            "Python/YAML/TXT file must be LF-only (docker cp / CRLF hygiene)"
        )


def test_workflows_dir_contains_all_seven_yamls(paths):
    yamls = sorted(p.name for p in paths.workflows_dir.glob("*.yaml"))
    expected = sorted([
        # v1
        "auto_wrap.yaml",
        "manual_wrap.yaml",
        # Phase 2 (PLAN.md PHASE 2 WS-C): 5 new operator workflows.
        "daedalus_loader_wrap.yaml",
        "daedalus_manual_wrap.yaml",
        "full_matrix.yaml",
        "phishing_kit.yaml",
        "scan_gated_wrap.yaml",
    ])
    assert yamls == expected, (
        "Payload_Type/erebus/erebus_eventing/workflows/: expected exactly "
        f"{expected}, got {yamls}; a missing Phase 2 workflow means its "
        "pipeline is unreachable from the Eventing UI"
    )


def test_eventing_dir_has_no_stray_packages(paths):
    stray = [
        str(p.relative_to(paths.repo_root))
        for p in paths.eventing_dir.rglob("*.py")
        if p.name == "__init__.py" and p.parent != paths.eventing_dir
    ]
    assert not stray, (
        "Payload_Type/erebus/erebus_eventing/: nested __init__.py found "
        f"({stray}); a tests/__init__.py would make pytest import the parent "
        "package and pull mythic_container"
    )


def test_rabbitmq_config_parses(paths):
    import json

    cfg = json.loads(paths.rabbitmq_config.read_bytes().decode("utf-8"))
    assert cfg.get("mythic_server_host"), (
        "Payload_Type/erebus/rabbitmq_config.json: mythic_server_host missing; "
        "the eventing GraphQL endpoints derive from it"
    )