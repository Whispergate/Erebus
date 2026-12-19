"""T1 workflow YAML checks: both workflows must parse (pyyaml) and match the
frozen PLAN.md contract: trigger wiring, container/function references,
object-form scoped step token, valid env JSON, and no unresolved templates.
"""

import json

import yaml

AUTO = "Payload_Type/erebus/erebus_eventing/workflows/auto_wrap.yaml"
MANUAL = "Payload_Type/erebus/erebus_eventing/workflows/manual_wrap.yaml"

EXPECTED_SCOPES = {
    "payload.read",
    "payload.write",
    "file.read",
    "tag.read",
    "tag.write",
}


def _load(path):
    return yaml.safe_load(path.read_bytes().decode("utf-8"))


def _steps(data, fname):
    steps = data.get("steps")
    assert isinstance(steps, list) and steps, f"{fname}: no steps list"
    return steps


def test_auto_wrap_trigger_wiring(paths):
    data = _load(paths.auto_wrap_yaml)
    assert data["trigger"] == "payload_build_finish", (
        f"{AUTO}: trigger must be 'payload_build_finish', got "
        f"{data.get('trigger')!r}"
    )
    td = data.get("trigger_data") or {}
    assert td.get("payload_types") == [], (
        f"{AUTO}: trigger_data.payload_types must be an empty list (match all "
        "payload types), got {td.get('payload_types')!r}"
    )
    assert data.get("run_as") == "bot", (
        f"{AUTO}: run_as must be 'bot', got {data.get('run_as')!r}"
    )
    assert data.get("name"), f"{AUTO}: workflow name missing"


def test_manual_wrap_trigger_wiring(paths):
    data = _load(paths.manual_wrap_yaml)
    assert data["trigger"] == "manual", (
        f"{MANUAL}: trigger must be 'manual', got {data.get('trigger')!r}"
    )
    assert data.get("run_as") == "bot", (
        f"{MANUAL}: run_as must be 'bot', got {data.get('run_as')!r}"
    )
    env = data.get("environment") or {}
    assert "PAYLOAD_UUID" in env, (
        f"{MANUAL}: environment block must declare PAYLOAD_UUID (operator "
        "sets it in the Eventing UI run dialog)"
    )
    assert data.get("name"), f"{MANUAL}: workflow name missing"


def test_steps_reference_erebus_eventing_wrap_payload(paths):
    for path, fname in ((paths.auto_wrap_yaml, AUTO), (paths.manual_wrap_yaml, MANUAL)):
        data = _load(path)
        for step in _steps(data, fname):
            ad = step.get("action_data") or {}
            if step.get("action") == "conditional_check":
                # the loop-guard gate step: same container, gate function
                assert ad.get("container_name") == "erebus_eventing", (
                    f"{fname}: step {step.get('name')!r} action_data.container_name "
                    f"must be 'erebus_eventing', got {ad.get('container_name')!r}"
                )
                assert ad.get("function_name") == "check_wrappable", (
                    f"{fname}: step {step.get('name')!r} action_data.function_name "
                    f"must be 'check_wrappable', got {ad.get('function_name')!r}"
                )
                continue
            assert ad.get("container_name") == "erebus_eventing", (
                f"{fname}: step {step.get('name')!r} action_data.container_name "
                f"must be 'erebus_eventing', got {ad.get('container_name')!r}"
            )
            assert ad.get("function_name") == "wrap_payload", (
                f"{fname}: step {step.get('name')!r} action_data.function_name "
                f"must be 'wrap_payload', got {ad.get('function_name')!r}"
            )
            assert step.get("action") == "custom_function", (
                f"{fname}: step {step.get('name')!r} action must be "
                f"'custom_function', got {step.get('action')!r}"
            )


def test_step_token_is_scoped_object_form(paths):
    for path, fname in ((paths.auto_wrap_yaml, AUTO), (paths.manual_wrap_yaml, MANUAL)):
        data = _load(path)
        for step in _steps(data, fname):
            inputs = step.get("inputs") or {}
            token = inputs.get("mythic_api_token")
            assert token is not None, (
                f"{fname}: step {step.get('name')!r} inputs must declare a "
                "mythic_api_token"
            )
            assert not isinstance(token, str), (
                f"{fname}: step {step.get('name')!r} uses the legacy scalar "
                "'mythic_api_token: <string>' shorthand; v4 needs the object "
                "form with type + scopes"
            )
            assert isinstance(token, dict), (
                f"{fname}: step {step.get('name')!r} mythic_api_token must be "
                f"a mapping, got {type(token).__name__}"
            )
            assert token.get("type") == "mythic.apitoken", (
                f"{fname}: step {step.get('name')!r} token type must be "
                f"'mythic.apitoken', got {token.get('type')!r}"
            )
            scopes = token.get("scopes")
            assert isinstance(scopes, list), (
                f"{fname}: step {step.get('name')!r} token scopes must be a "
                f"list, got {scopes!r}"
            )
            if step.get("action") != "conditional_check":
                assert EXPECTED_SCOPES <= set(scopes), (
                    f"{fname}: step {step.get('name')!r} token scopes "
                    f"{sorted(set(scopes))} missing "
                    f"{sorted(EXPECTED_SCOPES - set(scopes))}"
                )
            else:
                # the loop-guard gate only reads the payload and tags
                assert set(scopes) == {"payload.read", "tag.read"}, (
                    f"{fname}: gate step {step.get('name')!r} token scopes "
                    f"must be exactly ['payload.read', 'tag.read'], got "
                    f"{sorted(set(scopes))}"
                )


def test_env_formats_is_valid_json_of_known_presets(paths, presets_module):
    known = set(presets_module.PRESETS)
    for path, fname in ((paths.auto_wrap_yaml, AUTO), (paths.manual_wrap_yaml, MANUAL)):
        data = _load(path)
        env = data.get("environment") or {}
        assert "FORMATS" in env, f"{fname}: environment block missing FORMATS"
        raw = env["FORMATS"]
        assert isinstance(raw, str) and "\n" not in raw, (
            f"{fname}: env.FORMATS must be a single-line JSON string, got "
            f"{raw!r}"
        )
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise AssertionError(f"{fname}: env.FORMATS is not valid JSON: {exc}")
        assert isinstance(parsed, list) and parsed, (
            f"{fname}: env.FORMATS must parse to a non-empty JSON list, got "
            f"{parsed!r}"
        )
        for entry in parsed:
            assert isinstance(entry, dict), (
                f"{fname}: env.FORMATS entries must be objects, got {entry!r}"
            )
            preset = entry.get("preset")
            assert preset in known, (
                f"{fname}: env.FORMATS entry preset {preset!r} is not a "
                f"presets.PRESETS key (known: {sorted(known)})"
            )


def test_env_defaults_are_valid(paths):
    for path, fname in ((paths.auto_wrap_yaml, AUTO), (paths.manual_wrap_yaml, MANUAL)):
        data = _load(path)
        env = data.get("environment") or {}
        assert "OVERRIDES" in env, f"{fname}: environment block missing OVERRIDES"
        try:
            ov = json.loads(env["OVERRIDES"])
        except ValueError as exc:
            raise AssertionError(f"{fname}: env.OVERRIDES is not valid JSON: {exc}")
        assert isinstance(ov, dict), (
            f"{fname}: env.OVERRIDES must parse to a dict, got {ov!r}"
        )
        assert "TAG_ARTIFACTS" in env, f"{fname}: environment block missing TAG_ARTIFACTS"
        assert str(env["TAG_ARTIFACTS"]).strip().lower() in ("true", "false"), (
            f"{fname}: env.TAG_ARTIFACTS must be true/false, got "
            f"{env['TAG_ARTIFACTS']!r}"
        )
        assert "TIMEOUT" in env, f"{fname}: environment block missing TIMEOUT"
        assert str(env["TIMEOUT"]).strip().isdigit(), (
            f"{fname}: env.TIMEOUT must be seconds digits, got "
            f"{env['TIMEOUT']!r}"
        )


def test_step_inputs_no_unresolved_templates(paths):
    for path, fname in ((paths.auto_wrap_yaml, AUTO), (paths.manual_wrap_yaml, MANUAL)):
        text = path.read_bytes().decode("utf-8")
        assert "{{" not in text, (
            f"{fname}: unresolved {{{{...}}}} template left in the workflow "
            "text; step inputs must be concrete values or env.* references"
        )
        data = _load(path)
        for step in _steps(data, fname):
            inputs = step.get("inputs") or {}
            for key, val in inputs.items():
                if isinstance(val, str):
                    assert not (val.startswith("{{") and val.endswith("}}")), (
                        f"{fname}: input {key!r} is an unresolved template "
                        f"{val!r}"
                    )


def test_auto_wrap_input_references(paths):
    data = _load(paths.auto_wrap_yaml)
    steps = _steps(data, AUTO)
    step = next(s for s in steps if s.get("action") == "custom_function")
    inputs = step.get("inputs") or {}
    assert inputs.get("payload_uuid") == "env.uuid", (
        f"{AUTO}: the auto-wrap step must source payload_uuid from env.uuid "
        f"(the payload_build_finish trigger payload), got "
        f"{inputs.get('payload_uuid')!r}"
    )
    for key in ("formats", "overrides", "tag_artifacts", "timeout"):
        assert inputs.get(key) == f"env.{key.upper()}", (
            f"{AUTO}: input {key!r} must fall back to the workflow env block "
            f"(env.{key.upper()}), got {inputs.get(key)!r}"
        )


def test_manual_wrap_input_references(paths):
    data = _load(paths.manual_wrap_yaml)
    step = _steps(data, MANUAL)[0]
    inputs = step.get("inputs") or {}
    assert inputs.get("payload_uuid") == "env.PAYLOAD_UUID", (
        f"{MANUAL}: the manual-wrap step must source payload_uuid from "
        f"env.PAYLOAD_UUID (operator-set in the run dialog), got "
        f"{inputs.get('payload_uuid')!r}"
    )
    for key in ("formats", "overrides", "tag_artifacts", "timeout"):
        assert inputs.get(key) == f"env.{key.upper()}", (
            f"{MANUAL}: input {key!r} must fall back to the workflow env "
            f"block (env.{key.upper()}), got {inputs.get(key)!r}"
        )


# ---------------------------------------------------------------------------
# Phase 2 additions (PLAN.md PHASE 2 WS-C): the five new operator workflows
# ---------------------------------------------------------------------------

PHASE2_WORKFLOWS = [
    "daedalus_loader_wrap.yaml",
    "daedalus_manual_wrap.yaml",
    "full_matrix.yaml",
    "phishing_kit.yaml",
    "scan_gated_wrap.yaml",
]

ALL_SEVEN_WORKFLOWS = [
    "auto_wrap.yaml",
    "manual_wrap.yaml",
    *PHASE2_WORKFLOWS,
]

DAEDALUS_AUTO = (
    "Payload_Type/erebus/erebus_eventing/workflows/daedalus_loader_wrap.yaml"
)
DAEDALUS_MANUAL = (
    "Payload_Type/erebus/erebus_eventing/workflows/daedalus_manual_wrap.yaml"
)
FULL_MATRIX = "Payload_Type/erebus/erebus_eventing/workflows/full_matrix.yaml"
PHISHING_KIT = (
    "Payload_Type/erebus/erebus_eventing/workflows/phishing_kit.yaml"
)
SCAN_GATED = (
    "Payload_Type/erebus/erebus_eventing/workflows/scan_gated_wrap.yaml"
)

# The daedalus workflows are two-step chains (the scan_gated_wrap pattern):
# step 1 invokes Daedalus's own build_and_scan function as a workflow step,
# step 2 is the Erebus wrap behind it. A workflow-step invocation needs no
# eventing.write scope (that scope was only for the invoke mutation).
DAEDALUS_BUILD_SCOPES = {
    "payload.read",
    "file.read",
    "file.write",
    "tag.read",
    "tag.write",
}
DAEDALUS_WRAP_SCOPES = {
    "payload.read",
    "payload.write",
    "file.read",
    "tag.read",
    "tag.write",
}

# Step 1 (Daedalus build_and_scan) env keys, mirroring Daedalus's own
# auto_build workflow, plus the step 2 (Erebus wrap) gate keys.
DAEDALUS_ENV_KEYS = [
    "PROVIDER",
    "JOB",
    "JENKINS_URL",
    "JENKINS_USER",
    "JENKINS_TOKEN",
    "LANGUAGE",
    "OUTPUT_FORMAT",
    "OBFUSCATION",
    "CALYPSO_MODE",
    "PACKER_PRESET",
    "PACKER_FLAGS",
    "SIGNING_PROFILE",
    "PE_SANITISE",
    "TARGET_ARCH",
    "LITTERBOX_SCAN",
    "LITTERBOX_URL",
    "SCAN_TYPE",
    "OPERATOR_ID",
    "CAMPAIGN_TAG",
    "TIMEOUT",
    "WRAP_TIMEOUT",
    "SCAN_THRESHOLD",
    "DAEDALUS_REUSE_WAIT",
    "DAEDALUS_ON_MISSING",
]
# Step 1 input names, mirroring Daedalus's own build_and_scan step block.
DAEDALUS_BUILD_INPUTS = [
    "provider",
    "job",
    "jenkins_token",
    "timeout",
    "language",
    "output_format",
    "obfuscation",
    "calypso_mode",
    "packer_preset",
    "packer_flags",
    "signing_profile",
    "pe_sanitise",
    "target_arch",
    "litterbox_scan",
    "litterbox_url",
    "scan_type",
    "operator_id",
    "campaign_tag",
]


def _wf(paths, name):
    path = paths.workflows_dir / name
    assert path.is_file(), (
        f"Payload_Type/erebus/erebus_eventing/workflows/: {name} missing"
    )
    return path


def test_workflows_dir_contains_all_seven_yamls(paths):
    yamls = sorted(p.name for p in paths.workflows_dir.glob("*.yaml"))
    assert yamls == sorted(ALL_SEVEN_WORKFLOWS), (
        "Payload_Type/erebus/erebus_eventing/workflows/: expected exactly "
        f"{sorted(ALL_SEVEN_WORKFLOWS)}, got {yamls}"
    )


def _assert_token(fname, step):
    inputs = step.get("inputs") or {}
    token = inputs.get("mythic_api_token")
    assert token is not None, (
        f"{fname}: step {step.get('name')!r} inputs must declare a "
        "mythic_api_token"
    )
    assert isinstance(token, dict) and token.get("type") == "mythic.apitoken", (
        f"{fname}: step {step.get('name')!r} token must be the v4 object "
        f"form (type: mythic.apitoken), got {token!r}"
    )
    scopes = token.get("scopes")
    assert isinstance(scopes, list) and all(isinstance(s, str) for s in scopes), (
        f"{fname}: step {step.get('name')!r} token scopes must be a list of "
        f"strings, got {scopes!r}"
    )
    return set(scopes)


def test_every_workflow_token_is_object_form(paths):
    for name in ALL_SEVEN_WORKFLOWS:
        data = _load(_wf(paths, name))
        for step in _steps(data, name):
            _assert_token(name, step)


def test_daedalus_workflows_reference_daedalus_ia_pipeline(paths):
    """The daedalus workflows are two-step chains (scan_gated_wrap pattern):
    step 1 is Daedalus's own build_and_scan, step 2 is the Erebus wrap
    behind it via depends_on. No eventing.write anywhere."""
    cases = [
        ("daedalus_loader_wrap.yaml", DAEDALUS_AUTO, "payload_build_finish"),
        ("daedalus_manual_wrap.yaml", DAEDALUS_MANUAL, "manual"),
    ]
    for name, fname, trigger in cases:
        data = _load(_wf(paths, name))
        assert data["trigger"] == trigger, (
            f"{fname}: trigger must be {trigger!r}, got {data.get('trigger')!r}"
        )
        assert data.get("run_as") == "bot", (
            f"{fname}: run_as must be 'bot', got {data.get('run_as')!r}"
        )
        steps = _steps(data, fname)
        assert len(steps) == 3, (
            f"{fname}: the daedalus chain must be three steps "
            "(loop guard, build_and_scan, then the Erebus wrap), got "
            f"{len(steps)}"
        )
        gate, build, wrap = steps
        gad = gate.get("action_data") or {}
        assert gate.get("action") == "conditional_check", (
            f"{fname}: step 1 must be the conditional_check loop guard, got "
            f"action {gate.get('action')!r}"
        )
        assert gad.get("container_name") == "erebus_eventing", (
            f"{fname}: the gate must run in 'erebus_eventing', got "
            f"{gad.get('container_name')!r}"
        )
        assert gad.get("function_name") == "check_wrappable", (
            f"{fname}: the gate must call 'check_wrappable', got "
            f"{gad.get('function_name')!r}"
        )
        assert gad.get("steps") == ["build_and_scan", "wrap_payload_ia"], (
            f"{fname}: the gate must name the steps it can skip, got "
            f"{gad.get('steps')!r}"
        )
        bad = build.get("action_data") or {}
        assert build.get("name") == "build_and_scan", (
            f"{fname}: step 1 name must be 'build_and_scan', got "
            f"{build.get('name')!r}"
        )
        assert bad.get("container_name") == "daedalus", (
            f"{fname}: step 1 container must be 'daedalus', got "
            f"{bad.get('container_name')!r}"
        )
        assert bad.get("function_name") == "build_and_scan", (
            f"{fname}: step 1 function must be 'build_and_scan', got "
            f"{bad.get('function_name')!r}"
        )
        build_scopes = _assert_token(fname, build)
        assert build_scopes == DAEDALUS_BUILD_SCOPES, (
            f"{fname}: the build step token must carry "
            f"{sorted(DAEDALUS_BUILD_SCOPES)}, got {sorted(build_scopes)}"
        )
        wad = wrap.get("action_data") or {}
        assert wrap.get("name") == "wrap_payload_ia", (
            f"{fname}: step 2 name must be 'wrap_payload_ia', got "
            f"{wrap.get('name')!r}"
        )
        assert wrap.get("depends_on") == ["check_wrappable", "build_and_scan"], (
            f"{fname}: the wrap step must depend on the gate and the build "
            f"step, got {wrap.get('depends_on')!r}"
        )
        assert wad.get("container_name") == "erebus_eventing", (
            f"{fname}: step 2 container must be 'erebus_eventing', got "
            f"{wad.get('container_name')!r}"
        )
        assert wad.get("function_name") == "daedalus_ia_pipeline", (
            f"{fname}: step 2 function must be 'daedalus_ia_pipeline', got "
            f"{wad.get('function_name')!r}"
        )
        wrap_scopes = _assert_token(fname, wrap)
        assert wrap_scopes == DAEDALUS_WRAP_SCOPES, (
            f"{fname}: the wrap step token must carry "
            f"{sorted(DAEDALUS_WRAP_SCOPES)} (no eventing.write: the build "
            f"is a workflow step, not an invoke mutation), got "
            f"{sorted(wrap_scopes)}"
        )
        for step in steps:
            scopes = (step.get("inputs") or {}).get("mythic_api_token")
            if isinstance(scopes, dict):
                assert "eventing.write" not in scopes.get("scopes", []), (
                    f"{fname}: no daedalus-chain step may request "
                    "eventing.write"
                )


def test_daedalus_workflows_env_and_input_wiring(paths):
    cases = [
        ("daedalus_loader_wrap.yaml", DAEDALUS_AUTO, "env.uuid"),
        ("daedalus_manual_wrap.yaml", DAEDALUS_MANUAL, "env.PAYLOAD_UUID"),
    ]
    for name, fname, uuid_ref in cases:
        data = _load(_wf(paths, name))
        env = data.get("environment") or {}
        for key in ["FORMATS", "OVERRIDES", "TAG_ARTIFACTS", *DAEDALUS_ENV_KEYS]:
            assert key in env, (
                f"{fname}: environment block missing the daedalus key {key!r}"
            )
        if name == "daedalus_manual_wrap.yaml":
            assert "PAYLOAD_UUID" in env, (
                f"{fname}: manual trigger needs the operator-set PAYLOAD_UUID "
                "env key"
            )
        _, build, wrap = _steps(data, fname)
        build_inputs = build.get("inputs") or {}
        assert build_inputs.get("payload_uuid") == uuid_ref, (
            f"{fname}: build step payload_uuid must be {uuid_ref!r}, got "
            f"{build_inputs.get('payload_uuid')!r}"
        )
        for key in DAEDALUS_BUILD_INPUTS:
            env_key = "TIMEOUT" if key == "timeout" else key.upper()
            assert build_inputs.get(key) == f"env.{env_key}", (
                f"{fname}: build step input {key!r} must fall back to "
                f"env.{env_key}, got {build_inputs.get(key)!r}"
            )
        wrap_inputs = wrap.get("inputs") or {}
        assert wrap_inputs.get("payload_uuid") == uuid_ref, (
            f"{fname}: wrap step payload_uuid must be {uuid_ref!r}, got "
            f"{wrap_inputs.get('payload_uuid')!r}"
        )
        for key, env_key in (
            ("formats", "FORMATS"),
            ("overrides", "OVERRIDES"),
            ("tag_artifacts", "TAG_ARTIFACTS"),
            ("timeout", "WRAP_TIMEOUT"),
            ("reuse_wait", "DAEDALUS_REUSE_WAIT"),
            ("on_missing", "DAEDALUS_ON_MISSING"),
            ("scan_threshold", "SCAN_THRESHOLD"),
        ):
            assert wrap_inputs.get(key) == f"env.{env_key}", (
                f"{fname}: wrap step input {key!r} must fall back to "
                f"env.{env_key}, got {wrap_inputs.get(key)!r}"
            )


def test_full_matrix_and_phishing_kit_workflows(paths):
    cases = [
        ("full_matrix.yaml", FULL_MATRIX, "full_matrix", "1800"),
        ("phishing_kit.yaml", PHISHING_KIT, "phishing_kit", "900"),
    ]
    for name, fname, preset, timeout in cases:
        data = _load(_wf(paths, name))
        assert data["trigger"] == "manual", (
            f"{fname}: trigger must be 'manual' (operator supplies the "
            f"payload uuid), got {data.get('trigger')!r}"
        )
        assert data.get("run_as") == "bot", (
            f"{fname}: run_as must be 'bot', got {data.get('run_as')!r}"
        )
        env = data.get("environment") or {}
        assert "PAYLOAD_UUID" in env, (
            f"{fname}: manual trigger needs the operator-set PAYLOAD_UUID "
            "env key"
        )
        assert str(env.get("TIMEOUT", "")).strip() == timeout, (
            f"{fname}: env.TIMEOUT must be {timeout!r}, got "
            f"{env.get('TIMEOUT')!r}"
        )
        try:
            formats = json.loads(env["FORMATS"])
        except (KeyError, ValueError) as exc:
            raise AssertionError(f"{fname}: env.FORMATS not valid JSON: {exc}")
        assert formats == [{"preset": preset}], (
            f"{fname}: env.FORMATS must be [{{'preset': '{preset}'}}], got "
            f"{formats!r}"
        )
        steps = _steps(data, fname)
        assert len(steps) == 1, (
            f"{fname}: expected a single wrap step, got {len(steps)}"
        )
        step = steps[0]
        ad = step.get("action_data") or {}
        assert ad.get("container_name") == "erebus_eventing", (
            f"{fname}: step action_data.container_name must be "
            f"'erebus_eventing', got {ad.get('container_name')!r}"
        )
        assert ad.get("function_name") == "wrap_payload", (
            f"{fname}: step action_data.function_name must be "
            f"'wrap_payload', got {ad.get('function_name')!r}"
        )
        scopes = _assert_token(fname, step)
        assert EXPECTED_SCOPES <= scopes, (
            f"{fname}: wrap step token must carry at least the v1 scopes "
            f"{sorted(EXPECTED_SCOPES)}, got {sorted(scopes)}"
        )


def test_scan_gated_wrap_two_steps(paths):
    data = _load(_wf(paths, "scan_gated_wrap.yaml"))
    assert data["trigger"] == "payload_build_finish", (
        f"{SCAN_GATED}: trigger must be 'payload_build_finish', got "
        f"{data.get('trigger')!r}"
    )
    steps = _steps(data, SCAN_GATED)
    assert len(steps) == 3, (
        f"{SCAN_GATED}: expected the gated scan-then-wrap pipeline "
        "(loop guard + two steps), got {len(steps)} steps"
    )
    gate, scan, wrap = steps
    gad = gate.get("action_data") or {}
    assert gate.get("action") == "conditional_check", (
        f"{SCAN_GATED}: step 1 must be the conditional_check loop guard, "
        f"got action {gate.get('action')!r}"
    )
    assert gad.get("function_name") == "check_wrappable", (
        f"{SCAN_GATED}: the gate must call 'check_wrappable', got "
        f"{gad.get('function_name')!r}"
    )
    assert gad.get("steps") == ["scan_payload", "wrap_payload"], (
        f"{SCAN_GATED}: the gate must name the steps it can skip, got "
        f"{gad.get('steps')!r}"
    )
    # step 2: Sphinx LitterBox scan of the fresh payload
    assert scan.get("name") == "scan_payload", (
        f"{SCAN_GATED}: the scan step must be named 'scan_payload', got "
        f"{scan.get('name')!r}"
    )
    scan_ad = scan.get("action_data") or {}
    assert scan_ad.get("container_name") == "sphinx", (
        f"{SCAN_GATED}: step 1 must run in the 'sphinx' container, got "
        f"{scan_ad.get('container_name')!r}"
    )
    assert scan_ad.get("function_name") == "execute_script", (
        f"{SCAN_GATED}: step 1 must call the sphinx 'execute_script' "
        f"function, got {scan_ad.get('function_name')!r}"
    )
    # step 3: the wrap depends on the gate and the scan, gate input on
    assert wrap.get("name") == "wrap_payload", (
        f"{SCAN_GATED}: the wrap step must be named 'wrap_payload', got "
        f"{wrap.get('name')!r}"
    )
    assert wrap.get("depends_on") == ["check_wrappable", "scan_payload"], (
        f"{SCAN_GATED}: the wrap step must depend on the gate and the scan, "
        f"got {wrap.get('depends_on')!r}"
    )
    wrap_ad = wrap.get("action_data") or {}
    assert wrap_ad.get("container_name") == "erebus_eventing", (
        f"{SCAN_GATED}: wrap action_data.container_name must be "
        f"'erebus_eventing', got {wrap_ad.get('container_name')!r}"
    )
    assert wrap_ad.get("function_name") == "wrap_payload", (
        f"{SCAN_GATED}: wrap action_data.function_name must be "
        f"'wrap_payload', got {wrap_ad.get('function_name')!r}"
    )
    scan_gate = (wrap.get("inputs") or {}).get("scan_gate")
    assert isinstance(scan_gate, str) and scan_gate.strip().lower() == "true", (
        f"{SCAN_GATED}: the wrap step must set the literal input "
        f"scan_gate: 'true', got {scan_gate!r}"
    )
    assert not str(scan_gate).startswith("env."), (
        f"{SCAN_GATED}: scan_gate must be a literal 'true', not an env.* "
        "reference"
    )
    # neither step needs eventing.write: both call plain custom functions
    for step in steps:
        scopes = _assert_token(SCAN_GATED, step)
        assert "eventing.write" not in scopes, (
            f"{SCAN_GATED}: step {step.get('name')!r} does not invoke other "
            "containers' eventing functions, so its token must NOT carry the "
            "eventing.write scope"
        )


def test_every_workflow_formats_preset_is_known(paths, presets_module):
    known = set(presets_module.PRESETS)
    for name in ALL_SEVEN_WORKFLOWS:
        data = _load(_wf(paths, name))
        env = data.get("environment") or {}
        assert "FORMATS" in env, f"{name}: environment block missing FORMATS"
        raw = env["FORMATS"]
        assert isinstance(raw, str) and "\n" not in raw, (
            f"{name}: env.FORMATS must be a single-line JSON string, got "
            f"{raw!r}"
        )
        try:
            parsed = json.loads(raw)
        except ValueError as exc:
            raise AssertionError(f"{name}: env.FORMATS is not valid JSON: {exc}")
        assert isinstance(parsed, list) and parsed, (
            f"{name}: env.FORMATS must parse to a non-empty JSON list, got "
            f"{parsed!r}"
        )
        for entry in parsed:
            assert isinstance(entry, dict), (
                f"{name}: env.FORMATS entries must be objects, got {entry!r}"
            )
            preset = entry.get("preset")
            assert preset in known, (
                f"{name}: env.FORMATS entry preset {preset!r} is not a "
                f"presets.PRESETS key (known: {sorted(known)})"
            )