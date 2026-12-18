"""Shared T1 fixtures: paths into the Erebus container and text-parsed indexes.

The suite is STATIC: it never imports mythic_container, so it runs on a bare
host (no Docker, no Mythic). Only presets.py (stdlib) and mythic_client.py
(stdlib + httpx) are ever imported directly, each loaded from its file path so
the erebus_eventing package __init__ (which pulls mythic_container via
eventing.py) is never executed.
"""

import importlib.util
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

TESTS_DIR = Path(__file__).resolve().parent
EVENTING_DIR = TESTS_DIR.parent                 # Payload_Type/erebus/erebus_eventing
EREBUS_DIR = EVENTING_DIR.parent               # Payload_Type/erebus
REPO_ROOT = EREBUS_DIR.parents[1]              # repo root (Payload_Type/erebus/../..)

PATHS = SimpleNamespace(
    repo_root=REPO_ROOT,
    eventing_dir=EVENTING_DIR,
    workflows_dir=EVENTING_DIR / "workflows",
    auto_wrap_yaml=EVENTING_DIR / "workflows" / "auto_wrap.yaml",
    manual_wrap_yaml=EVENTING_DIR / "workflows" / "manual_wrap.yaml",
    eventing_py=EVENTING_DIR / "eventing.py",
    init_py=EVENTING_DIR / "__init__.py",
    mythic_client_py=EVENTING_DIR / "mythic_client.py",
    presets_py=EVENTING_DIR / "presets.py",
    builder_py=EREBUS_DIR / "erebus_wrapper" / "erebus" / "builder.py",
    main_py=EREBUS_DIR / "main.py",
    requirements_txt=EREBUS_DIR / "requirements.txt",
    rabbitmq_config=EREBUS_DIR / "rabbitmq_config.json",
    docs_index=REPO_ROOT / "documentation-wrapper" / "erebus_eventing" / "_index.md",
)


@pytest.fixture(scope="session")
def paths():
    return PATHS


def load_module_from_path(name: str, path: Path):
    """Import a standalone module by file path (no package __init__ chain)."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None, f"could not create module spec for {path}"
    assert spec.loader is not None, f"module spec for {path} has no loader"
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def presets_module():
    """presets.py imported directly (stdlib only, safe on a bare host)."""
    return load_module_from_path("erebus_presets_under_test", PATHS.presets_py)


def parse_builder_params(src: str) -> dict:
    """Text-parse BuildParameter(...) blocks out of builder.py source.

    builder.py carries CRLF line endings; names/values are quoted literals
    and never span lines, so a \r-tolerant regex on the decoded text is safe.
    Returns {name: {"ptype": str|None, "choices": [str], "required": bool}}.
    """
    params: dict = {}
    block_re = re.compile(
        r'BuildParameter\(\s*name\s*=\s*"([^"]+)",\s*(.*?)(?=\s*BuildParameter\(\s*name|\Z)',
        re.S,
    )
    for m in block_re.finditer(src):
        name, body = m.group(1), m.group(2)
        ptype = re.search(r"parameter_type\s*=\s*BuildParameterType\.(\w+)", body)
        choices_m = re.search(r"choices\s*=\s*\[(.*?)\]", body, re.S)
        choices = re.findall(r'"([^"]+)"', choices_m.group(1)) if choices_m else []
        required = re.search(r"required\s*=\s*True", body) is not None
        params[name] = {
            "ptype": ptype.group(1) if ptype else None,
            "choices": choices,
            "required": required,
        }
    return params


@pytest.fixture(scope="session")
def builder_params():
    """Index of every BuildParameter in erebus_wrapper/erebus/builder.py."""
    src = PATHS.builder_py.read_bytes().decode("utf-8")
    return parse_builder_params(src)


@pytest.fixture(scope="session")
def builder_source():
    return PATHS.builder_py.read_bytes().decode("utf-8")