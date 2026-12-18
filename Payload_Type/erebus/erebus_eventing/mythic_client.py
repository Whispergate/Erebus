"""GraphQL helpers for the erebus_eventing container.

This module deliberately imports only stdlib + httpx (no mythic_container)
so the presets/validation test suite can exercise it in bare environments.

Endpoints:
- MYTHIC_GRAPHQL: env MYTHIC_GRAPHQL, default derived from
  rabbitmq_config.json ('mythic_server_host') -> https://<host>:7443/graphql
  (no trailing slash; nginx edge, not the docker-internal mythic_graphql).
- MYTHIC_SERVER: env MYTHIC_SERVER, default http://<host>:17443 (file server;
  defined for parity, not used in v1).
- TLS verification is off by default (self-signed edge); opt in with
  EREBUS_EVENTING_VERIFY_SSL=1.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path

import httpx

logger = logging.getLogger("erebus_eventing")


def _config_host() -> str:
    """Read mythic_server_host from the container's rabbitmq_config.json.

    Layout note: this file sits at Payload_Type/erebus/erebus_eventing/
    mythic_client.py and the config at Payload_Type/erebus/
    rabbitmq_config.json -> parents[1].
    """
    cfg_path = Path(__file__).parents[1] / "rabbitmq_config.json"
    try:
        cfg = json.loads(cfg_path.read_text())
        host = cfg.get("mythic_server_host")
        if host:
            return str(host)
    except Exception as exc:
        logger.warning("Could not read %s (%r); falling back to 127.0.0.1", cfg_path, exc)
    return "127.0.0.1"


_HOST = _config_host()
MYTHIC_GRAPHQL = os.getenv("MYTHIC_GRAPHQL") or f"https://{_HOST}:7443/graphql"
MYTHIC_SERVER = os.getenv("MYTHIC_SERVER") or f"http://{_HOST}:17443"
VERIFY_SSL = os.getenv("EREBUS_EVENTING_VERIFY_SSL", "").lower() in ("1", "true", "yes")

_TIMEOUT = 30.0
_POLL_START = 5.0
_POLL_MAX = 30.0
_POLL_BACKOFF = 1.5
_BUILDING_PHASES = ("building", "")
_SUCCESS_PHASE = "success"


# ---------------------------------------------------------------------------
# GraphQL documents
# ---------------------------------------------------------------------------

_QUERY_PAYLOAD = """
query ErebusEventingPayload($uuid: String!) {
    payload(where: {uuid: {_eq: $uuid}}) {
        id
        os
        payloadtype { name wrapper }
        filemetum { filename }
    }
}
"""

_CREATE_PAYLOAD = """
mutation ErebusEventingCreatePayload($definition: String!) {
    createPayload(payloadDefinition: $definition) { uuid status error }
}
"""

_QUERY_BUILD = """
query ErebusEventingBuild($uuid: String!) {
    payload(where: {uuid: {_eq: $uuid}}) { id build_phase build_message }
}
"""

_QUERY_TAGTYPE = """
query ErebusEventingGetTagtype($name: String!) {
    tagtype(where: {name: {_eq: $name}}) { id }
}
"""

_INVOKE_CUSTOM_FUNCTION = """
mutation ErebusEventingInvokeCustomFunction(
    $container_name: String!,
    $function_name: String!,
    $inputs: jsonb!
) {
    eventingInvokeCustomFunction(
        container_name: $container_name,
        function_name: $function_name,
        inputs: $inputs
    ) { status error output }
}
"""

_INSERT_TAGTYPE = """
mutation ErebusEventingCreateTagtype($name: String!, $color: String!, $description: String!) {
    insert_tagtype_one(object: {name: $name, color: $color, description: $description}) { id }
}
"""

_INSERT_TAG = """
mutation ErebusEventingInsertTag(
    $tagtype_id: Int!, $payload_id: Int!,
    $source: String!, $url: String!, $data: jsonb!
) {
    insert_tag_one(object: {
        tagtype_id: $tagtype_id,
        payload_id: $payload_id,
        source: $source,
        url: $url,
        data: $data
    }) { id }
}
"""

_TAG_NAME = "Erebus: Auto IA"
_TAG_COLOR = "#673AB7"
_TAG_DESCRIPTION = "Erebus eventing automatic initial-access artifact"
_TAG_SOURCE = "erebus_eventing"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

async def _gql(headers: dict, query: str, variables: dict) -> dict:
    """POST one GraphQL request; return body['data']; raise on errors.

    The Mythic nginx edge canonicalizes /graphql to /graphql/ with a 301,
    which httpx surfaces as an error instead of following. Retry once
    against the redirect Location, preserving method and body (httpx
    cannot be trusted to keep POST on a 301 across versions).
    """
    url = MYTHIC_GRAPHQL
    payload = {"query": query, "variables": variables}
    async with httpx.AsyncClient(verify=VERIFY_SSL, timeout=_TIMEOUT) as client:
        r = await client.post(url, headers=headers, json=payload)
        if r.status_code in (301, 302, 307, 308):
            location = r.headers.get("location", "")
            if location:
                url = str(httpx.URL(url).join(location))
                r = await client.post(url, headers=headers, json=payload)
        r.raise_for_status()
        body = r.json()
        if "errors" in body:
            raise RuntimeError(f"GraphQL error: {body['errors']}")
        return body.get("data", {})


def _decode_bytea(val) -> str:
    """Decode a Postgres bytea-ish filename coming back from GraphQL."""
    if not val:
        return ""
    if isinstance(val, str) and (val.startswith("\\x") or val.startswith("x")):
        hex_str = val.lstrip("\\").lstrip("x")
        try:
            return bytes.fromhex(hex_str).decode("utf-8", errors="replace")
        except ValueError:
            return val
    return val if isinstance(val, str) else str(val)


async def _query_payload(headers: dict, uuid: str):
    """Return the payload row (id, os, payloadtype, decoded filename) or None."""
    data = await _gql(headers, _QUERY_PAYLOAD, {"uuid": uuid})
    rows = data.get("payload") or []
    if not rows:
        return None
    row = rows[0]
    row["filename"] = _decode_bytea((row.get("filemetum") or {}).get("filename"))
    return row


async def _invoke_custom_function(
    headers: dict,
    container_name: str,
    function_name: str,
    inputs: dict,
) -> dict:
    """Invoke another container's custom function via
    eventingInvokeCustomFunction (the Daedalus/Sphinx container-to-container
    pattern). The caller's step token travels inside ``inputs`` under the
    ``mythic_api_token`` key.

    Returns the result dict {status, error, output}.
    """
    data = await _gql(
        headers,
        _INVOKE_CUSTOM_FUNCTION,
        {
            "container_name": container_name,
            "function_name": function_name,
            "inputs": inputs,
        },
    )
    return data.get("eventingInvokeCustomFunction") or {}


async def _query_latest_tag(
    headers: dict,
    payload_id: int,
    *,
    source: str = "",
    tagtype_prefix: str = "",
):
    """Newest tag on a payload (order_by id desc, limit 1), optionally
    filtered by tag source (e.g. 'daedalus') and/or tagtype-name prefix
    (e.g. 'Sphinx:').

    Returns the tag row ({id, data, tagtype: {name}}) or None when no tag
    matches.
    """
    filters = ["payload_id: {_eq: $payload_id}"]
    variables: dict = {"payload_id": payload_id}
    args = ["$payload_id: Int!"]
    if source:
        filters.append("source: {_eq: $source}")
        variables["source"] = source
        args.append("$source: String!")
    if tagtype_prefix:
        filters.append("tagtype: {name: {_like: $tagtype_prefix}}")
        variables["tagtype_prefix"] = tagtype_prefix
        args.append("$tagtype_prefix: String!")

    query = (
        f"query ErebusEventingLatestTag({', '.join(args)}) {{\n"
        f"    tag(where: {{{', '.join(filters)}}},\n"
        "        order_by: {id: desc}, limit: 1) {\n"
        "        id\n        data\n        tagtype { name }\n    }\n}"
    )
    data = await _gql(headers, query, variables)
    rows = data.get("tag") or []
    return rows[0] if rows else None


# Consume-first reuse poll (v2): Daedalus' own auto_build workflow tags the
# source payload (source='daedalus') with data.artifact_file_id plus the
# risk verdict fields; this poll waits for that tag.
_ARTIFACT_POLL_START = 15.0
_ARTIFACT_POLL_MAX = 60.0
_ARTIFACT_POLL_BACKOFF = 1.5


def _tag_data_dict(raw) -> dict:
    """Tag ``data`` may arrive as a jsonb dict or a JSON string; return a dict."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


async def _wait_for_daedalus_artifact(
    headers: dict,
    payload_id: int,
    wait_seconds: int,
):
    """Wait for Daedalus' own workflow to publish its loader artifact.

    Polls the newest source='daedalus' tag on the payload (reusing
    _query_latest_tag; no new GraphQL queries) until its data carries
    artifact_file_id, sleeping 15s between checks with x1.5 backoff capped
    at 60s. ``wait_seconds`` == 0 means a single immediate check; otherwise
    the loop stops once the wait budget is exhausted.

    Returns {'file_id': str or None, 'verdict': str or None,
    'tag_data': dict or None}. The verdict comes from the same tag's
    data.risk_level when present.
    """
    interval = _ARTIFACT_POLL_START
    waited = 0.0
    budget = max(int(wait_seconds or 0), 0)
    while True:
        tag_row = None
        try:
            tag_row = await _query_latest_tag(headers, payload_id, source="daedalus")
        except Exception as exc:
            logger.warning("_wait_for_daedalus_artifact tag query failed: %r", exc)
        if tag_row:
            tag_data = _tag_data_dict(tag_row.get("data"))
            file_id = str(tag_data.get("artifact_file_id") or "").strip()
            if file_id:
                verdict = str(tag_data.get("risk_level") or "").strip().lower()
                return {
                    "file_id": file_id,
                    "verdict": verdict or None,
                    "tag_data": tag_data,
                }
        if waited >= budget:
            return {"file_id": None, "verdict": None, "tag_data": None}
        pause = min(interval, budget - waited)
        await asyncio.sleep(pause)
        waited += pause
        interval = min(interval * _ARTIFACT_POLL_BACKOFF, _ARTIFACT_POLL_MAX)


async def _create_payload(headers: dict, definition: dict):
    """createPayload with a JSON-string payloadDefinition.

    Returns (uuid, error). The definition must carry no 'uuid' field (sets ->
    unique collision), no 'c2_profiles' (wrapper) and no 'commands'.
    """
    data = await _gql(headers, _CREATE_PAYLOAD, {"definition": json.dumps(definition)})
    row = data.get("createPayload") or {}
    return row.get("uuid"), row.get("error")


async def _poll_build(headers: dict, uuid: str, timeout: int):
    """Poll build_phase every 5s (backoff x1.5 up to 30s) until terminal.

    Returns (ok, phase, build_message, payload_int_id). Terminal means
    build_phase not in ('building', ''); only 'success' counts as ok.
    """
    interval = _POLL_START
    elapsed = 0.0
    while elapsed < timeout:
        await asyncio.sleep(interval)
        elapsed += interval
        data = await _gql(headers, _QUERY_BUILD, {"uuid": uuid})
        rows = data.get("payload") or []
        if rows:
            row = rows[0]
            phase = row.get("build_phase") or ""
            if phase not in _BUILDING_PHASES:
                ok = phase == _SUCCESS_PHASE
                return ok, phase, row.get("build_message") or "", row.get("id")
        interval = min(interval * _POLL_BACKOFF, _POLL_MAX)
    return False, "timeout", f"timed out after {timeout}s waiting for build to leave 'building'", None


async def _tag_payload(
    headers: dict,
    payload_id: int,
    tag_data: dict,
    tag_name: str = _TAG_NAME,
    color: str = _TAG_COLOR,
    description: str = _TAG_DESCRIPTION,
    source: str = _TAG_SOURCE,
    url: str = "",
) -> None:
    """Lookup-or-create the tagtype, then insert_tag_one on the payload."""
    data = await _gql(headers, _QUERY_TAGTYPE, {"name": tag_name})
    tagtypes = data.get("tagtype") or []
    if tagtypes:
        tagtype_id = tagtypes[0]["id"]
    else:
        result = await _gql(headers, _INSERT_TAGTYPE, {
            "name": tag_name,
            "color": color,
            "description": description,
        })
        tagtype_id = (result.get("insert_tagtype_one") or {})["id"]

    await _gql(headers, _INSERT_TAG, {
        "tagtype_id": tagtype_id,
        "payload_id": payload_id,
        "source": source,
        "url": url,
        "data": tag_data,
    })
