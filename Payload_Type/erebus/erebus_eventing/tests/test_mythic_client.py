"""T1 checks for erebus_eventing/mythic_client.py: endpoint derivation,
env overrides, TLS default, the createPayload payloadDefinition shape
(text-parsed from eventing.py), and the build poll loop.
"""

import json
import re

import pytest

from conftest import load_module_from_path

CLIENT = "Payload_Type/erebus/erebus_eventing/mythic_client.py"
EVENTING = "Payload_Type/erebus/erebus_eventing/eventing.py"

pytest.importorskip("httpx", reason=f"{CLIENT} imports httpx at module scope")


def _client_src(paths) -> str:
    return paths.mythic_client_py.read_bytes().decode("utf-8")


def test_graphql_endpoint_derived_from_rabbitmq_config(paths, monkeypatch):
    for var in ("MYTHIC_GRAPHQL", "MYTHIC_SERVER", "EREBUS_EVENTING_VERIFY_SSL"):
        monkeypatch.delenv(var, raising=False)
    mc = load_module_from_path("erebus_client_default", paths.mythic_client_py)
    cfg = json.loads(paths.rabbitmq_config.read_bytes().decode("utf-8"))
    host = cfg["mythic_server_host"]
    assert mc.MYTHIC_GRAPHQL == f"https://{host}:7443/graphql", (
        f"{CLIENT}: default MYTHIC_GRAPHQL must derive from "
        f"rabbitmq_config.json mythic_server_host ({host}) as "
        f"'https://{host}:7443/graphql' (nginx edge), got {mc.MYTHIC_GRAPHQL!r}"
    )
    assert not mc.MYTHIC_GRAPHQL.endswith("/"), (
        f"{CLIENT}: MYTHIC_GRAPHQL must carry no trailing slash"
    )
    assert mc.MYTHIC_SERVER == f"http://{host}:17443", (
        f"{CLIENT}: default MYTHIC_SERVER must be http://{host}:17443, got "
        f"{mc.MYTHIC_SERVER!r}"
    )
    assert mc.VERIFY_SSL is False, (
        f"{CLIENT}: TLS verify must default OFF (self-signed nginx edge), got "
        f"{mc.VERIFY_SSL!r}"
    )


def test_graphql_endpoint_env_overrides(paths, monkeypatch):
    src = _client_src(paths)
    assert re.search(r"os\.getenv\(\s*['\"]MYTHIC_GRAPHQL['\"]\s*\)", src), (
        f"{CLIENT}: MYTHIC_GRAPHQL env override missing"
    )
    assert re.search(r"os\.getenv\(\s*['\"]MYTHIC_SERVER['\"]\s*\)", src), (
        f"{CLIENT}: MYTHIC_SERVER env override missing"
    )
    monkeypatch.setenv("MYTHIC_GRAPHQL", "https://override.example/graphql")
    monkeypatch.setenv("MYTHIC_SERVER", "http://override.example:17443")
    mc = load_module_from_path("erebus_client_env_over", paths.mythic_client_py)
    assert mc.MYTHIC_GRAPHQL == "https://override.example/graphql", (
        f"{CLIENT}: MYTHIC_GRAPHQL env override not honored, got "
        f"{mc.MYTHIC_GRAPHQL!r}"
    )
    assert mc.MYTHIC_SERVER == "http://override.example:17443", (
        f"{CLIENT}: MYTHIC_SERVER env override not honored, got "
        f"{mc.MYTHIC_SERVER!r}"
    )


def test_verify_ssl_env_opt_in(paths, monkeypatch):
    src = _client_src(paths)
    assert re.search(
        r"os\.getenv\(\s*['\"]EREBUS_EVENTING_VERIFY_SSL['\"]\s*,\s*['\"][^'\"]*['\"]",
        src,
    ), (
        f"{CLIENT}: EREBUS_EVENTING_VERIFY_SSL env must default to a falsy "
        "string (verify off unless opted in)"
    )
    monkeypatch.delenv("EREBUS_EVENTING_VERIFY_SSL", raising=False)
    mc_off = load_module_from_path("erebus_client_ssl_off", paths.mythic_client_py)
    assert mc_off.VERIFY_SSL is False, (
        f"{CLIENT}: VERIFY_SSL must be False with the env unset"
    )
    monkeypatch.setenv("EREBUS_EVENTING_VERIFY_SSL", "1")
    mc_on = load_module_from_path("erebus_client_ssl_on", paths.mythic_client_py)
    assert mc_on.VERIFY_SSL is True, (
        f"{CLIENT}: VERIFY_SSL must be True with "
        "EREBUS_EVENTING_VERIFY_SSL=1"
    )


def test_httpx_client_uses_verify_flag(paths):
    src = _client_src(paths)
    assert re.search(r"httpx\.AsyncClient\(\s*verify=VERIFY_SSL", src), (
        f"{CLIENT}: the httpx.AsyncClient must pass verify=VERIFY_SSL"
    )


def test_payload_definition_has_no_uuid_c2_profiles_commands(paths):
    src = paths.eventing_py.read_bytes().decode("utf-8")
    # wrapper payload type constant + object form
    assert re.search(
        r"_WRAPPER_PAYLOAD_TYPE[ \t]*=[ \t]*['\"]erebus_wrapper['\"]", src
    ), f"{EVENTING}: missing _WRAPPER_PAYLOAD_TYPE = 'erebus_wrapper'"
    assert re.search(
        r"['\"]payload_type['\"][ \t]*:[ \t]*_WRAPPER_PAYLOAD_TYPE", src
    ), (
        f"{EVENTING}: payloadDefinition must set payload_type: "
        "_WRAPPER_PAYLOAD_TYPE ('erebus_wrapper')"
    )
    assert re.search(
        r"['\"]wrapped_payload['\"][ \t]*:[ \t]*payload_uuid", src
    ), (
        f"{EVENTING}: payloadDefinition must set wrapped_payload: "
        "payload_uuid (the inner payload to wrap)"
    )
    for key in ("uuid", "c2_profiles", "commands"):
        assert not re.search(
            rf"['\"]{key}['\"][ \t]*:[ \t]", src
        ), (
            f"{EVENTING}: payloadDefinition must NOT set a {key!r} key "
            "(uuid sets -> unique collision; wrappers take no C2 profiles "
            "and no commands)"
        )


def test_payload_definition_carries_required_fields(paths):
    src = paths.eventing_py.read_bytes().decode("utf-8")
    for key in ("selected_os", "filename", "description", "build_parameters"):
        assert re.search(rf"['\"]{key}['\"][ \t]*:[ \t]", src), (
            f"{EVENTING}: payloadDefinition must set a {key!r} field"
        )
    assert re.search(
        r"\{[ \t]*['\"]name['\"][ \t]*:[ \t]*k,[ \t]*['\"]value['\"][ \t]*:[ \t]*v[ \t]*\}",
        src,
    ), (
        f"{EVENTING}: build_parameters entries must be "
        '{"name": ..., "value": ...} objects'
    )


def test_poll_loop_stops_when_not_building(paths):
    src = _client_src(paths)
    assert re.search(
        r"_BUILDING_PHASES[ \t]*=[ \t]*\(\s*['\"]building['\"]\s*,\s*['\"][^'\"]*['\"]\s*\)",
        src,
    ), f"{CLIENT}: missing _BUILDING_PHASES = ('building', '')"
    assert re.search(r"phase\s+not\s+in\s+_BUILDING_PHASES", src), (
        f"{CLIENT}: poll loop must exit when build_phase leaves the building "
        "phases"
    )
    assert re.search(
        r"_SUCCESS_PHASE[ \t]*=[ \t]*['\"]success['\"]", src
    ), f"{CLIENT}: missing _SUCCESS_PHASE = 'success'"
    assert re.search(r"phase[ \t]*==[ \t]*_SUCCESS_PHASE", src), (
        f"{CLIENT}: only build_phase == 'success' counts as a successful build"
    )


def test_poll_query_selects_by_uuid(paths):
    src = _client_src(paths)
    assert re.search(r"payload\(where:[ \t]*\{uuid:[ \t]*\{_eq:[ \t]*\$uuid\}\}\)", src.replace("\r\n", "\n").replace("\n", " ")) or re.search(
        r"payload\(where:[^)]*uuid[^)]*_eq[^)]*\$uuid", src
    ), (
        f"{CLIENT}: the build-status query must select the payload by uuid"
    )
    assert re.search(r"build_phase", src) and re.search(r"build_message", src), (
        f"{CLIENT}: the poll query must read build_phase and build_message"
    )
    assert re.search(r"createPayload\(", src), (
        f"{CLIENT}: createPayload mutation missing"
    )


# ---------------------------------------------------------------------------
# Phase 2 additions (PLAN.md PHASE 2): container-to-container invoke + the
# newest-tag query helpers used by daedalus_ia_pipeline and the scan gate
# ---------------------------------------------------------------------------


def test_invoke_custom_function_signature(paths):
    import inspect

    from conftest import load_module_from_path as _load

    mc = _load("erebus_client_invoke_sig", paths.mythic_client_py)
    assert hasattr(mc, "_invoke_custom_function"), (
        f"{CLIENT}: missing the _invoke_custom_function helper"
    )
    sig = inspect.signature(mc._invoke_custom_function)
    assert list(sig.parameters) == [
        "headers", "container_name", "function_name", "inputs",
    ], (
        f"{CLIENT}: _invoke_custom_function signature must be "
        f"(headers, container_name, function_name, inputs), got "
        f"{list(sig.parameters)}"
    )


def test_invoke_custom_function_mutation_shape(paths):
    src = _client_src(paths)
    assert re.search(r"mutation\s+\w*InvokeCustomFunction\w*", src), (
        f"{CLIENT}: no eventingInvokeCustomFunction mutation document"
    )
    assert "eventingInvokeCustomFunction(" in src, (
        f"{CLIENT}: the mutation must call eventingInvokeCustomFunction"
    )
    for var in ("container_name", "function_name"):
        assert re.search(
            rf"\${var}:\s*String!", src
        ), (
            f"{CLIENT}: the invoke mutation must declare ${var}: String!"
        )
    assert re.search(r"\$inputs:\s*jsonb!", src), (
        f"{CLIENT}: the invoke mutation must pass the inputs as jsonb"
    )
    assert re.search(r"\{\s*status\s+error\s+output\s*\}", src), (
        f"{CLIENT}: the invoke mutation must select status, error and output"
    )
    assert re.search(
        r"return data\.get\(['\"]eventingInvokeCustomFunction['\"]\)", src
    ) or re.search(
        r"data\.get\(['\"]eventingInvokeCustomFunction['\"]\)\s+or\s+\{\}", src
    ), (
        f"{CLIENT}: _invoke_custom_function must return the "
        "eventingInvokeCustomFunction result dict"
    )


def test_query_latest_tag_signature(paths):
    import inspect

    from conftest import load_module_from_path as _load

    mc = _load("erebus_client_tag_sig", paths.mythic_client_py)
    assert hasattr(mc, "_query_latest_tag"), (
        f"{CLIENT}: missing the _query_latest_tag helper"
    )
    sig = inspect.signature(mc._query_latest_tag)
    params = list(sig.parameters)
    assert params == ["headers", "payload_id", "source", "tagtype_prefix"], (
        f"{CLIENT}: _query_latest_tag signature must be (headers, payload_id, "
        f"*, source='', tagtype_prefix=''), got {params}"
    )
    for name in ("source", "tagtype_prefix"):
        p = sig.parameters[name]
        assert p.kind is inspect.Parameter.KEYWORD_ONLY, (
            f"{CLIENT}: _query_latest_tag parameter {name!r} must be "
            "keyword-only (after the *)"
        )
        assert p.default == "", (
            f"{CLIENT}: _query_latest_tag parameter {name!r} must default "
            f"to the empty string, got {p.default!r}"
        )


def test_query_latest_tag_filters(paths):
    src = _client_src(paths)
    # newest-tag semantics: order_by id desc, limit 1
    assert re.search(r"order_by:\s*\{\s*id:\s*desc\s*\}", src), (
        f"{CLIENT}: _query_latest_tag must order_by id desc"
    )
    assert re.search(r"limit:\s*1", src), (
        f"{CLIENT}: _query_latest_tag must limit 1 (the newest tag only)"
    )
    # optional filters keyed on the two documented kwargs (built as
    # GraphQL filter strings inside the helper)
    assert re.search(r"source:\s*\{\s*_eq:\s*\$source\s*\}", src), (
        f"{CLIENT}: _query_latest_tag must filter tag source via _eq"
    )
    assert re.search(
        r"tagtype:\s*\{\s*name:\s*\{\s*_like:\s*\$tagtype_prefix\s*\}\s*\}", src
    ), (
        f"{CLIENT}: _query_latest_tag must filter tagtype name via _like "
        "for the Sphinx:* prefix match"
    )