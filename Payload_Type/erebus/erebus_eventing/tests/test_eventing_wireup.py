"""T1 static wire-up checks for erebus_eventing/eventing.py.

Text-parses eventing.py (never imports it: eventing.py pulls mythic_container)
and asserts the frozen PLAN.md contract: class name, custom function name,
workflow registration, re-entrancy guard, apitoken dict-guard, input
resolution, and the multi-channel response.
"""

import re

EVENTING = "Payload_Type/erebus/erebus_eventing/eventing.py"


def _src(paths) -> str:
    return paths.eventing_py.read_bytes().decode("utf-8")


def test_eventing_class_and_container_name(paths):
    src = _src(paths)
    m = re.search(r"class\s+(\w+)\(\s*Eventing\s*\)\s*:", src)
    assert m, f"{EVENTING}: no 'class <Name>(Eventing):' declaration found"
    assert m.group(1) == "ErebusEventing", (
        f"{EVENTING}: the Eventing subclass must be named 'ErebusEventing', "
        f"got {m.group(1)!r}"
    )
    body = src[m.start():]
    nm = re.search(r"^[ \t]+name[ \t]*=[ \t]*['\"]([^'\"]+)['\"]", body, re.M)
    assert nm, f"{EVENTING}: ErebusEventing class has no 'name = ...' attribute"
    assert nm.group(1) == "erebus_eventing", (
        f"{EVENTING}: container name must be 'erebus_eventing', "
        f"got {nm.group(1)!r}"
    )


def test_custom_function_is_wrap_payload(paths):
    src = _src(paths)
    m = re.search(
        r"CustomFunctionDefinition\(\s*Name[ \t]*=[ \t]*['\"]([^'\"]+)['\"]", src
    )
    assert m, (
        f"{EVENTING}: no CustomFunctionDefinition(Name=...) found; the custom "
        "function must be declared with a Name kwarg"
    )
    assert m.group(1) == "wrap_payload", (
        f"{EVENTING}: CustomFunctionDefinition Name must be 'wrap_payload', "
        f"got {m.group(1)!r}"
    )
    fn = re.search(
        r"CustomFunctionDefinition\(\s*Name[ \t]*=[ \t]*['\"]wrap_payload['\"]"
        r"[\s\S]*?Function[ \t]*=[ \t]*wrap_payload", src)
    assert fn, (
        f"{EVENTING}: CustomFunctionDefinition must bind Name=wrap_payload "
        "to Function=wrap_payload (the conditional check's Function= "
        "binding legitimately names check_wrappable and is not a custom "
        "function)"
    )
    assert re.search(r"^async\s+def\s+wrap_payload\s*\(", src, re.M), (
        f"{EVENTING}: no 'async def wrap_payload(...)' function definition"
    )


def test_on_container_start_registers_workflows(paths):
    src = _src(paths)
    assert re.search(r"async\s+def\s+on_container_start", src), (
        f"{EVENTING}: no 'async def on_container_start' method"
    )
    assert "eventingImportContainerWorkflow" in src, (
        f"{EVENTING}: workflows must be registered via the "
        "eventingImportContainerWorkflow GraphQL mutation"
    )
    assert re.search(
        r"['\"]container_name['\"][ \t]*:[ \t]*['\"]erebus_eventing['\"]", src
    ), (
        f"{EVENTING}: registration must pass container_name 'erebus_eventing'"
    )
    assert re.search(
        r"['\"]delete_old_version['\"][ \t]*:[ \t]*True", src
    ), (
        f"{EVENTING}: registration must pass delete_old_version: True"
    )
    # registration runs on container start with the scoped startup token
    assert re.search(r"message\.APIToken", src), (
        f"{EVENTING}: on_container_start must register with the startup "
        "APIToken (message.APIToken)"
    )


def test_workflow_dir_glob(paths):
    src = _src(paths)
    assert re.search(
        r"Path\(__file__\)\s*\.parent\s*/\s*['\"]workflows['\"]", src
    ), (
        f"{EVENTING}: workflow dir must be Path(__file__).parent / 'workflows'"
    )
    assert re.search(r"\.glob\(\s*['\"]\*\.yaml['\"]\s*\)", src), (
        f"{EVENTING}: registration must glob 'workflows/*.yaml'"
    )


def test_reentrancy_guard(paths):
    src = _src(paths)
    assert re.search(
        r"\.get\(\s*['\"]wrapper['\"]\s*\)\s+is\s+True", src
    ), (
        f"{EVENTING}: re-entrancy guard must check payloadtype.wrapper is True"
    )
    assert re.search(r"endswith\(\s*['\"]_wrapper['\"]\s*\)", src), (
        f"{EVENTING}: re-entrancy guard must skip payload type names ending "
        "in '_wrapper'"
    )
    # the guard must short-circuit BEFORE any createPayload call
    guard = re.search(
        r"\.get\(\s*['\"]wrapper['\"]\s*\)\s+is\s+True", src
    )
    create = re.search(r"_create_payload", src)
    assert guard and create and guard.start() < create.start(), (
        f"{EVENTING}: re-entrancy guard must run before the first "
        "createPayload call, else auto_wrap loops on its own artifacts"
    )


def test_apitoken_dict_guard(paths):
    src = _src(paths)
    assert re.search(r"class\s+ErebusApiTokenError\(\s*RuntimeError\s*\)", src), (
        f"{EVENTING}: no 'class ErebusApiTokenError(RuntimeError)' for the "
        "failed-mint apitoken guard"
    )
    assert re.search(r"isinstance\(\s*token\s*,\s*dict\s*\)", src), (
        f"{EVENTING}: no isinstance(token, dict) check; a raw "
        "{type, scopes} apitoken dict would be repr'd into a Bearer header"
    )
    guard = re.search(r"isinstance\(\s*token\s*,\s*dict\s*\)", src)
    raise_re = re.search(r"raise\s+ErebusApiTokenError", src)
    assert raise_re and guard and raise_re.start() > guard.start(), (
        f"{EVENTING}: the isinstance(token, dict) check must raise "
        "ErebusApiTokenError (fail loudly, never continue)"
    )


def test_resolve_inputs_template_stripping(paths):
    src = _src(paths)
    # the {{...}} template regex literal, matched as plain source text
    assert r"\{\{.*\}\}" in src, (
        f"{EVENTING}: _UNRESOLVED_TEMPLATE must match unresolved {{...}} "
        "template strings"
    )
    assert re.search(r"^def\s+_resolve_inputs", src, re.M), (
        f"{EVENTING}: no _resolve_inputs helper (Daedalus pattern)"
    )


def test_resolve_inputs_env_fallbacks(paths):
    src = _src(paths)
    expected = {
        "payload_uuid": "PAYLOAD_UUID",
        "formats": "FORMATS",
        "overrides": "OVERRIDES",
        "tag_artifacts": "TAG_ARTIFACTS",
        "timeout": "TIMEOUT",
    }
    for key, env in expected.items():
        assert re.search(
            rf"['\"]{re.escape(key)}['\"][ \t]*:[ \t]*['\"]{env}['\"]", src
        ), (
            f"{EVENTING}: missing env-block fallback '{key}' -> '{env}' in the "
            "input-to-env mapping"
        )


def test_response_carries_message_and_stdout_stderr(paths):
    src = _src(paths)
    assert re.search(r"Message[ \t]*=[ \t]*message", src), (
        f"{EVENTING}: the response helper must set Message=message (some "
        "container versions have the field)"
    )
    assert re.search(r"StdOut[ \t]*=", src), (
        f"{EVENTING}: the response helper must also set StdOut="
        "(NewCustomEventingMessageResponse lacks Message on some versions)"
    )
    assert re.search(r"StdErr[ \t]*=", src), (
        f"{EVENTING}: the response helper must also set StdErr="
        "(NewCustomEventingMessageResponse lacks Message on some versions)"
    )


def test_package_init_exports_eventing(paths):
    src = paths.init_py.read_bytes().decode("utf-8")
    assert re.search(
        r"from\s+erebus_eventing\.eventing\s+import\s+ErebusEventing", src
    ), (
        "Payload_Type/erebus/erebus_eventing/__init__.py: must export "
        "ErebusEventing so 'import erebus_eventing' registers it"
    )


# ---------------------------------------------------------------------------
# Phase 2 additions (PLAN.md PHASE 2): daedalus_ia_pipeline + scan_gate
# ---------------------------------------------------------------------------


def _daedalus_body(src: str) -> str:
    """Slice the daedalus_ia_pipeline function body out of eventing.py."""
    start = src.find("async def daedalus_ia_pipeline")
    assert start != -1, (
        f"{EVENTING}: no 'async def daedalus_ia_pipeline' function definition"
    )
    end = src.find("_IMPORT_MUTATION", start)
    assert end != -1, f"{EVENTING}: daedalus_ia_pipeline body is unterminated"
    return src[start:end]


def test_daedalus_ia_pipeline_registered_second_after_wrap_payload(paths):
    src = _src(paths)
    names = re.findall(
        r"CustomFunctionDefinition\(\s*Name[ \t]*=[ \t]*['\"]([^'\"]+)['\"]", src
    )
    assert names == ["wrap_payload", "daedalus_ia_pipeline"], (
        f"{EVENTING}: custom_functions must register exactly ['wrap_payload', "
        f"'daedalus_ia_pipeline'] in that order (wrap_payload first keeps "
        f"v1 workflows stable), got {names!r}"
    )
    fns = re.findall(
        r"CustomFunctionDefinition\(\s*Name[ \t]*=[ \t]*['\"]([^'\"]+)['\"]"
        r"[\s\S]*?Function[ \t]*=[ \t]*(\w+)", src)
    assert [n for n, _ in fns] == ["wrap_payload", "daedalus_ia_pipeline"], (
        f"{EVENTING}: custom_functions must register exactly "
        "['wrap_payload', 'daedalus_ia_pipeline'] in that order, got "
        f"{[n for n, _ in fns]!r}"
    )
    assert [f for _, f in fns] == ["wrap_payload", "daedalus_ia_pipeline"], (
        f"{EVENTING}: Function= bindings must match the registration order, "
        f"got {[f for _, f in fns]!r}"
    )
    cond = re.findall(
        r"ConditionalCheckDefinition\(\s*Name[ \t]*=[ \t]*['\"]([^'\"]+)['\"]",
        src)
    assert cond == ["check_wrappable"], (
        f"{EVENTING}: conditional_checks must register the loop guard "
        f"'check_wrappable', got {cond!r}"
    )
    assert re.search(r"^async\s+def\s+daedalus_ia_pipeline\s*\(", src, re.M), (
        f"{EVENTING}: daedalus_ia_pipeline must be an async function bound "
        "into its CustomFunctionDefinition"
    )


def test_scan_gate_input_on_wrap_payload(paths):
    src = _src(paths)
    # env fallback mapping carries the new input
    assert re.search(
        r"['\"]scan_gate['\"][ \t]*:[ \t]*['\"]SCAN_GATE['\"]", src
    ), (
        f"{EVENTING}: the _INPUT_TO_ENV mapping must carry the new "
        "'scan_gate' -> 'SCAN_GATE' fallback"
    )
    # wrap_payload (not daedalus_ia_pipeline) consumes the input
    wrap = src[: src.find("async def daedalus_ia_pipeline")]
    assert re.search(
        r"_truthy\(\s*inputs\.get\(\s*['\"]scan_gate['\"][ \t]*\)", wrap
    ), (
        f"{EVENTING}: wrap_payload must resolve scan_gate via "
        "_truthy(inputs.get('scan_gate'))"
    )
    # Sphinx:* tagtype lookup + the high/critical refusal
    assert re.search(
        r"_query_latest_tag\(\s*headers,\s*inner_int_id,\s*"
        r"tagtype_prefix[ \t]*=[ \t]*['\"]Sphinx:['\"]",
        wrap,
    ), (
        f"{EVENTING}: the scan gate must query the newest Sphinx:* tag on "
        "the inner payload"
    )
    assert re.search(
        r"risk_level[ \t]*in[ \t]*\([ \t]*['\"]high['\"][ \t]*,[ \t]*"
        r"['\"]critical['\"][ \t]*\)",
        wrap,
    ), (
        f"{EVENTING}: the scan gate must skip the wrap when "
        "data.risk_level is high or critical"
    )


def test_daedalus_reentrancy_guard_before_create(paths):
    src = _src(paths)
    body = _daedalus_body(src)
    guard = re.search(r"_loop_guard_reason\s*\(", body)
    create = re.search(r"_create_payload", body)
    assert guard, (
        f"{EVENTING}: daedalus_ia_pipeline must keep the re-entrancy guard "
        "by calling _loop_guard_reason (fail-closed helper)"
    )
    # the helper carries the actual checks: wrapper flag, name suffix,
    # explicit wrapper type, and the own-artifact tag breaker
    h_start = src.find("async def _loop_guard_reason")
    assert h_start != -1, (
        f"{EVENTING}: no 'async def _loop_guard_reason' helper definition"
    )
    helper = src[h_start:src.find("async def ", h_start + 10)]
    for pattern in (
        r"\.get\(\s*['\"]wrapper['\"]\s*\)[ \t]*is[ \t]*True",
        r"endswith\(\s*['\"]_wrapper['\"]\s*\)",
        r"==\s*['\"]erebus_wrapper['\"]",
        r"source=\s*['\"]erebus_eventing['\"]",
        r"could not be resolved",
    ):
        assert re.search(pattern, helper), (
            f"{EVENTING}: the _loop_guard_reason helper must contain "
            f"{pattern!r} (fail-closed loop guard)"
        )
    assert create and guard.start() < create.start(), (
        f"{EVENTING}: the daedalus_ia_pipeline re-entrancy guard must run "
        "before the first createPayload call, else the auto workflow loops "
        "on its own artifacts"
    )


def test_daedalus_invoke_targets_build_and_scan(paths):
    src = _src(paths)
    body = _daedalus_body(src)
    # the Daedalus target function is a named module constant
    assert re.search(
        r"_DAEDALUS_FUNCTION[ \t]*=[ \t]*['\"]build_and_scan['\"]", src
    ), (
        f"{EVENTING}: the Daedalus target must be named as "
        "_DAEDALUS_FUNCTION = 'build_and_scan'"
    )
    assert "mythic_client._invoke_custom_function" in body, (
        f"{EVENTING}: daedalus_ia_pipeline must invoke Daedalus via "
        "mythic_client._invoke_custom_function "
        "(eventingInvokeCustomFunction)"
    )
    assert re.search(
        r"mythic_client\._invoke_custom_function\(\s*headers,\s*"
        r"daedalus_container,\s*_DAEDALUS_FUNCTION", body
    ), (
        f"{EVENTING}: the invoke must pass the container name and the "
        "build_and_scan function"
    )
    # the step token travels through to Daedalus inside the inputs
    assert re.search(
        r"['\"]mythic_api_token['\"][ \t]*:[ \t]*token", body
    ), (
        f"{EVENTING}: the invoke inputs must pass the step token through "
        "under the mythic_api_token key"
    )


def test_daedalus_output_parsing_regexes(paths):
    src = _src(paths)
    body = _daedalus_body(src)
    assert re.search(
        r"_FILE_ID_RE[ \t]*=[ \t]*re\.compile\(\s*r[\"']file_id="
        r"\(\[0-9a-fA-F-\]\{36\}\)[\"']", src
    ), (
        f"{EVENTING}: missing _FILE_ID_RE (file_id=<uuid> parsing of the "
        "Daedalus build_and_scan output)"
    )
    assert re.search(
        r"_LITTERBOX_VERDICT_RE[ \t]*=[ \t]*re\.compile\(", src
    ) and re.search(
        r"LitterBox:\\s\*\(?low\|medium\|high\|critical\)?\\s\*risk", src
    ), (
        f"{EVENTING}: missing the 'LitterBox: <level> risk' verdict regex"
    )
    assert "_FILE_ID_RE.search" in body and "_LITTERBOX_VERDICT_RE.search" in body, (
        f"{EVENTING}: daedalus_ia_pipeline must search the invoke output "
        "with both output-parsing regexes"
    )


def test_daedalus_tag_fallback(paths):
    src = _src(paths)
    body = _daedalus_body(src)
    assert re.search(
        r"_query_latest_tag\(\s*headers,\s*inner_int_id,\s*"
        r"source[ \t]*=[ \t]*['\"]daedalus['\"]",
        body,
    ), (
        f"{EVENTING}: daedalus_ia_pipeline must fall back to the newest "
        "source='daedalus' tag on the inner payload"
    )
    assert re.search(
        r"tag_data\.get\(\s*['\"]artifact_file_id['\"]", body
    ), (
        f"{EVENTING}: the tag fallback must read data.artifact_file_id from "
        "the daedalus tag"
    )


def test_scan_threshold_rank_gate(paths):
    src = _src(paths)
    body = _daedalus_body(src)
    # rank ordering low < medium < high < critical; 'none'/empty disables
    assert re.search(
        r"_SCAN_RANK[ \t]*=[ \t]*\{\s*['\"]low['\"][ \t]*:[ \t]*1,\s*"
        r"['\"]medium['\"][ \t]*:[ \t]*2,\s*['\"]high['\"][ \t]*:[ \t]*3,\s*"
        r"['\"]critical['\"][ \t]*:[ \t]*4",
        src,
    ), (
        f"{EVENTING}: _SCAN_RANK must order low=1/medium=2/high=3/"
        "critical=4 for the scan_threshold gate"
    )
    assert re.search(
        r"threshold_rank[ \t]*=[ \t]*_parse_scan_rank\(\s*inputs\.get\("
        r"\s*['\"]scan_threshold['\"]", body
    ), (
        f"{EVENTING}: the threshold must come from the scan_threshold input "
        "(env SCAN_THRESHOLD)"
    )
    assert re.search(
        r"threshold_rank[ \t]*and[ \t]*verdict_rank[ \t]*>=[ \t]*threshold_rank",
        body,
    ), (
        f"{EVENTING}: the gate must abort before wrapping when the parsed "
        "verdict rank is at or above the threshold rank (rank 0 disables)"
    )


def test_provided_loader_param_injection_in_daedalus(paths):
    src = _src(paths)
    body = _daedalus_body(src)
    # frozen seam param names as module constants
    assert re.search(
        r"_LOADER_SOURCE_PARAM[ \t]*=[ \t]*['\"]0\.1b Loader Source['\"]", src
    ), (
        f"{EVENTING}: _LOADER_SOURCE_PARAM must name the builder param "
        "'0.1b Loader Source'"
    )
    assert re.search(
        r"_LOADER_FILE_PARAM[ \t]*=[ \t]*['\"]0\.1c Provided Loader File['\"]",
        src,
    ), (
        f"{EVENTING}: _LOADER_FILE_PARAM must name the builder param "
        "'0.1c Provided Loader File'"
    )
    assert re.search(
        r"_LOADER_SOURCE_PROVIDED[ \t]*=[ \t]*['\"]Provided Loader['\"]", src
    ), (
        f"{EVENTING}: _LOADER_SOURCE_PROVIDED must be 'Provided Loader'"
    )
    # the injection happens into the merged build params, per format entry,
    # and wins over any override
    assert re.search(
        r"merged\[_LOADER_SOURCE_PARAM\][ \t]*=[ \t]*_LOADER_SOURCE_PROVIDED",
        body,
    ), (
        f"{EVENTING}: daedalus_ia_pipeline must inject "
        "{'0.1b Loader Source': 'Provided Loader'} into every format entry"
    )
    assert re.search(
        r"merged\[_LOADER_FILE_PARAM\][ \t]*=[ \t]*loader_file_id", body
    ), (
        f"{EVENTING}: daedalus_ia_pipeline must inject "
        "{'0.1c Provided Loader File': <file_id>} into every format entry"
    )


def test_daedalus_env_fallbacks(paths):
    src = _src(paths)
    expected = {
        "scan_gate": "SCAN_GATE",
        "daedalus_container": "DAEDALUS_CONTAINER",
        "provider": "PROVIDER",
        "job": "JOB",
        "language": "LANGUAGE",
        "litterbox_url": "LITTERBOX_URL",
        "scan_type": "SCAN_TYPE",
        "edr_profile": "EDR_PROFILE",
        "obfuscation": "OBFUSCATION",
        "packer_preset": "PACKER_PRESET",
        "packer_flags": "PACKER_FLAGS",
        "signing_profile": "SIGNING_PROFILE",
        "pe_sanitise": "PE_SANITISE",
        "target_arch": "TARGET_ARCH",
        "artifact_name": "ARTIFACT_NAME",
        "daedalus_timeout": "DAEDALUS_TIMEOUT",
        "scan_threshold": "SCAN_THRESHOLD",
    }
    for key, env in expected.items():
        assert re.search(
            rf"['\"]{re.escape(key)}['\"][ \t]*:[ \t]*['\"]{env}['\"]", src
        ), (
            f"{EVENTING}: missing env-block fallback '{key}' -> '{env}' in "
            "the input-to-env mapping"
        )