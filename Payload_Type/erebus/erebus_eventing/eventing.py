"""Erebus eventing container: auto-wrap built payloads into initial-access
artifacts via the erebus_wrapper payload type.

Structure mirrors the Sphinx v4 eventing pattern (workflow registration via
eventingImportContainerWorkflow) and the Daedalus _resolve_inputs pattern
(template stripping, env fallbacks, scoped-token guard).
"""

from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path

from mythic_container.EventingBase import (
    ConditionalCheckDefinition,
    ConditionalCheckEventingMessage,
    ConditionalCheckEventingMessageResponse,
    CustomFunctionDefinition,
    Eventing,
    NewCustomEventingMessage,
    NewCustomEventingMessageResponse,
)
from mythic_container.SharedClasses import (
    ContainerOnStartMessage,
    ContainerOnStartMessageResponse,
)

from erebus_eventing import mythic_client, presets

logger = logging.getLogger("erebus_eventing")

WORKFLOWS_DIR = Path(__file__).parent / "workflows"

_UNRESOLVED_TEMPLATE = re.compile(r"^\{\{.*\}\}$")

_DEFAULT_FORMATS = [{"preset": "iso"}]
_DEFAULT_TIMEOUT = 900
_DEFAULT_DAEDALUS_CONTAINER = "daedalus"
_DEFAULT_DAEDALUS_TIMEOUT = 600
_WRAPPER_PAYLOAD_TYPE = "erebus_wrapper"

# Shared by wrap_payload and daedalus_ia_pipeline: every input carries a
# workflow env-block fallback key (Daedalus pattern).
_INPUT_TO_ENV = {
    "payload_uuid": "PAYLOAD_UUID",
    "formats": "FORMATS",
    "overrides": "OVERRIDES",
    "tag_artifacts": "TAG_ARTIFACTS",
    "timeout": "TIMEOUT",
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
    "reuse_wait": "DAEDALUS_REUSE_WAIT",
    "on_missing": "DAEDALUS_ON_MISSING",
}

_TOKEN_SCOPES_HINT = (
    "payload.read, payload.write, file.read, tag.read, tag.write"
)


class ErebusApiTokenError(RuntimeError):
    """Raised when the v4 scoped step token is not usable."""


def _resp(success: bool, message: str) -> NewCustomEventingMessageResponse:
    """Build a response carrying the message on every channel the
    NewCustomEventingMessageResponse supports (Message kwarg included for
    container versions that have the field; older ones swallow it via
    **kwargs, so StdOut/StdErr carry it too)."""
    return NewCustomEventingMessageResponse(
        Success=success,
        Message=message,
        StdOut=message if success else "",
        StdErr="" if success else message,
    )


def _truthy(val) -> bool:
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in ("true", "1", "yes", "on")


def _resolve_inputs(msg: NewCustomEventingMessage) -> dict:
    """Build a resolved inputs dict from the message (Daedalus pattern).

    1. Strips unresolved ``{{...}}`` template strings to empty.
    2. Fills blanks from ``msg.Environment`` (the workflow's env block).
    3. Guards the v4 scoped step token: if Mythic fails to mint it the raw
       ``{type, scopes}`` dict arrives instead of a string - fail loudly so
       no Bearer header is ever built from a dict repr.
    4. Pulls ``payload_uuid`` from ``msg.ActionData`` for trigger-sourced
       events (payload_build_finish).
    """
    raw = msg.Inputs or {}
    env = msg.Environment or {}
    action = msg.ActionData or {}

    out: dict = {}
    unresolved = []
    for key, val in raw.items():
        if isinstance(val, str) and _UNRESOLVED_TEMPLATE.match(val):
            unresolved.append(key)
            out[key] = ""
        else:
            out[key] = val
    if unresolved:
        logger.info("Unresolved templates cleared: %s", unresolved)

    filled = []
    for input_key, env_key in _INPUT_TO_ENV.items():
        if not out.get(input_key):
            val = env.get(env_key) or ""
            if val:
                out[input_key] = val
                filled.append(f"{input_key}={env_key}")
    if filled:
        logger.info("Inputs filled from environment block: %s", filled)

    token = out.get("mythic_api_token")
    if isinstance(token, dict):
        raise ErebusApiTokenError(
            "mythic_api_token arrived as a raw {type, scopes} object - "
            "Mythic failed to mint the scoped step token. Fix the "
            "workflow's mythic.apitoken input (scopes: "
            f"{_TOKEN_SCOPES_HINT}). Refusing to continue."
        )
    if not out.get("mythic_api_token"):
        logger.warning(
            "No mythic_api_token in step inputs; Mythic calls will fail. "
            "v4 workflows must declare a mythic.apitoken input with the "
            "scopes the function needs."
        )

    if not out.get("payload_uuid"):
        trigger_uuid = (
            action.get("payload_uuid")
            or action.get("uuid")
            or (action.get("payload") or {}).get("uuid", "")
        )
        if trigger_uuid:
            out["payload_uuid"] = trigger_uuid
            logger.info("payload_uuid resolved from trigger ActionData: %s", trigger_uuid)

    logger.info(
        "Resolved inputs: %s",
        {k: (v[:30] + "..." if isinstance(v, str) and len(v) > 30 else v)
         for k, v in out.items() if v},
    )
    return out


def _parse_formats(raw) -> list:
    """Parse the formats input into a list of entry dicts.

    Accepts a JSON string or a native list; bare string entries are
    normalised to {"preset": <name>}. Defaults to [{"preset": "iso"}] when
    empty/unparseable.
    """
    entries = None
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            parsed = None
        if isinstance(parsed, list):
            entries = parsed
    elif isinstance(raw, list):
        entries = raw

    if not entries:
        logger.warning("formats input empty/unparseable (%r); defaulting to %s", raw, _DEFAULT_FORMATS)
        return [dict(_DEFAULT_FORMATS[0])]

    normalized = []
    for entry in entries:
        if isinstance(entry, str):
            normalized.append({"preset": entry})
        elif isinstance(entry, dict):
            normalized.append(entry)
        else:
            logger.warning("Ignoring malformed formats entry: %r", entry)
    return normalized


def _parse_overrides(raw) -> dict:
    """Parse the global overrides input into a dict (JSON string or dict)."""
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except (ValueError, TypeError):
            pass
    return {}


def _parse_timeout(raw) -> int:
    try:
        timeout = int(str(raw).strip())
    except (ValueError, TypeError):
        return _DEFAULT_TIMEOUT
    return timeout if timeout > 0 else _DEFAULT_TIMEOUT


def _parse_daedalus_timeout(raw) -> int:
    """Daedalus build_and_scan poll timeout (env DAEDALUS_TIMEOUT, default 600)."""
    if raw in (None, ""):
        return _DEFAULT_DAEDALUS_TIMEOUT
    try:
        timeout = int(str(raw).strip())
    except (ValueError, TypeError):
        return _DEFAULT_DAEDALUS_TIMEOUT
    return timeout if timeout > 0 else _DEFAULT_DAEDALUS_TIMEOUT


# Consume-first (v2): seconds to wait for Daedalus' own artifact tag before
# falling back to skip/build. 0 (the default) means a single immediate check.
_DEFAULT_REUSE_WAIT = 0
# Consume-first (v2): what to do when no reusable Daedalus artifact shows up
# inside the wait budget. 'skip' returns success without any createPayload;
# 'build' runs the v1 inline build_and_scan flow.
_ON_MISSING_CHOICES = ("skip", "build")
_DEFAULT_ON_MISSING = "skip"


def _parse_reuse_wait(raw) -> int:
    """Seconds to wait for the Daedalus artifact tag (env DAEDALUS_REUSE_WAIT).

    Default 0 (a single immediate check); negative/garbage values fall back
    to 0.
    """
    if raw in (None, ""):
        return _DEFAULT_REUSE_WAIT
    try:
        val = int(str(raw).strip())
    except (ValueError, TypeError):
        return _DEFAULT_REUSE_WAIT
    return val if val >= 0 else _DEFAULT_REUSE_WAIT


def _coerce_dict(raw) -> dict:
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


# LitterBox risk ranking for the scan_threshold gate ('none'/empty disables).
_SCAN_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _parse_scan_rank(raw) -> int:
    """Rank of a scan_threshold / verdict level; 0 disables the gate."""
    val = str(raw or "").strip().lower()
    return _SCAN_RANK.get(val, 0)


# ---------------------------------------------------------------------------
# Formats-entry resolution (v2 schema; shared by wrap_payload and
# daedalus_ia_pipeline). Entries are dicts of:
#   preset          required: name into presets.PRESETS
#   filename        optional: createPayload 'filename' override
#   overrides       optional: per-entry build-parameter overrides
#   container       optional: presets.CONTAINERS alias layered over the
#                   preset (its '3.0 Container Type' overlay wins over the
#                   preset's own container default)
#   outer_transport optional: presets.OUTER_TRANSPORT alias pinned into
#                   '3.0T Outer Transport' (no 'none' key; omitting the
#                   entry key means the builder default 'None')
# Merge order (PLAN.md PHASE 3): preset params < container overlay <
# outer transport < global OVERRIDES < entry overrides < (daedalus
# provided-loader params, applied by that caller LAST). Unknown entry
# keys are ignored (logged). Unknown preset/container/outer_transport
# values error ONLY that entry; the remaining entries still build.
# ---------------------------------------------------------------------------
_ENTRY_KEYS = {"preset", "filename", "overrides", "container", "outer_transport"}


def _resolve_entry(entry: dict, global_overrides: dict):
    """Resolve one formats entry into (preset_name, merged, filename, error).

    ``error`` is None on success, otherwise a per-entry message line. The
    merged dict is a fresh copy; callers may still add parameters on top
    (the daedalus pipeline appends its loader-seam params so they win).
    """
    if not isinstance(entry, dict):
        return (
            str(entry or ""),
            None,
            None,
            f"{entry!r}: error: malformed formats entry (expected a dict)",
        )

    preset_name = str(entry.get("preset") or "").strip()
    preset_params = presets.PRESETS.get(preset_name)
    if preset_params is None:
        known = ", ".join(sorted(presets.PRESETS))
        return (
            preset_name,
            None,
            None,
            f"{preset_name or '<empty>'}: error: unknown preset "
            f"{preset_name!r} (known: {known})",
        )

    unknown_keys = [k for k in entry if k not in _ENTRY_KEYS]
    if unknown_keys:
        logger.info(
            "Ignoring unknown formats-entry keys %s on preset %r",
            unknown_keys,
            preset_name,
        )

    merged = dict(preset_params)

    container = entry.get("container")
    if container not in (None, ""):
        container = str(container).strip()
        overlay = presets.CONTAINERS.get(container)
        if overlay is None:
            known = ", ".join(sorted(presets.CONTAINERS))
            return (
                preset_name,
                None,
                None,
                f"{preset_name}: error: unknown container alias {container!r} "
                f"(known: {known})",
            )
        merged.update(overlay)

    transport = entry.get("outer_transport")
    if transport not in (None, ""):
        transport = str(transport).strip()
        choice = presets.OUTER_TRANSPORT.get(transport)
        if choice is None:
            known = ", ".join(sorted(presets.OUTER_TRANSPORT))
            return (
                preset_name,
                None,
                None,
                f"{preset_name}: error: unknown outer_transport alias "
                f"{transport!r} (known: {known})",
            )
        merged["3.0T Outer Transport"] = choice

    merged.update(global_overrides)
    entry_overrides = entry.get("overrides")
    if isinstance(entry_overrides, dict):
        merged.update(entry_overrides)

    filename = (
        entry.get("filename")
        or presets.PRESET_FILENAMES.get(preset_name)
        or f"erebus_{preset_name}"
    )
    return preset_name, merged, filename, None


# ---------------------------------------------------------------------------
# Custom function: wrap_payload
# ---------------------------------------------------------------------------

async def _loop_guard_reason(headers: dict, payload_uuid: str, inner: dict):
    """Return a skip reason when this payload must never be wrapped, else None.

    Fail-closed by design. payload_build_finish fires for every artifact
    these workflows create, so any fail-open path here is an infinite
    loop: wrapper payloads get re-wrapped, the re-wrap produces another
    payload, and the cycle never ends. Refuses on: a wrapper payload type
    (flag or name), an unresolvable payload type, or a payload already
    tagged as one of our own artifacts (tag source 'erebus_eventing',
    the belt-and-braces breaker that holds even if the payloadtype schema
    drifts).
    """
    ptype = inner.get("payloadtype") or {}
    ptype_name = str(ptype.get("name") or "").strip()
    if ptype.get("wrapper") is True:
        return (
            f"payload type {ptype_name or '(unknown)'} is a wrapper "
            "(re-entrancy guard)"
        )
    if ptype_name.endswith("_wrapper") or ptype_name == "erebus_wrapper":
        return f"payload type {ptype_name!r} is a wrapper (re-entrancy guard)"
    if not ptype_name:
        return (
            "payload type could not be resolved - refusing "
            "(fail-closed re-entrancy guard)"
        )
    inner_int_id = inner.get("id")
    if inner_int_id:
        try:
            own = await mythic_client._query_latest_tag(
                headers, inner_int_id, source="erebus_eventing"
            )
        except Exception:
            own = None
        if own:
            return (
                "payload is already an Erebus eventing artifact "
                "(tag source=erebus_eventing)"
            )
    return None


async def wrap_payload(msg: NewCustomEventingMessage) -> NewCustomEventingMessageResponse:
    try:
        try:
            inputs = _resolve_inputs(msg)
        except ErebusApiTokenError as exc:
            logger.error("wrap_payload aborted: %s", exc)
            return _resp(False, str(exc))

        token = inputs.get("mythic_api_token") or ""
        if not token:
            return _resp(
                False,
                "mythic_api_token input missing - v4 workflows must declare "
                f"a mythic.apitoken input with scopes: {_TOKEN_SCOPES_HINT}.",
            )
        headers = {"Authorization": f"Bearer {token}"}

        payload_uuid = str(inputs.get("payload_uuid") or "").strip()
        if not payload_uuid:
            return _resp(
                False,
                "payload_uuid input missing - set it via the workflow input "
                "(env.uuid for payload_build_finish) or the manual run dialog.",
            )

        formats = _parse_formats(inputs.get("formats"))
        global_overrides = _parse_overrides(inputs.get("overrides"))
        tag_artifacts = _truthy(inputs.get("tag_artifacts"))
        timeout = _parse_timeout(inputs.get("timeout"))

        # ------------------------------------------------------------------
        # RE-ENTRANCY GUARD (critical): payload_build_finish fires for the
        # artifacts this function itself creates. The first Mythic call is
        # the trigger payload's payloadtype lookup - if it is a wrapper
        # payload type, skip silently with Success=True so the workflow
        # does not loop.
        # ------------------------------------------------------------------
        inner = await mythic_client._query_payload(headers, payload_uuid)
        if inner is None:
            return _resp(False, f"Payload {payload_uuid!r} not found in Mythic")

        reason = await _loop_guard_reason(headers, payload_uuid, inner)
        if reason:
            return _resp(True, f"Skipping wrap of {payload_uuid}: {reason}.")

        inner_os = str(inner.get("os") or "Windows")
        inner_int_id = inner.get("id")

        # ------------------------------------------------------------------
        # SCAN GATE (optional, default off): query the inner payload's
        # newest Sphinx:* tagtype tag and refuse the wrap when its
        # data.risk_level is high or critical. Fail-open on a missing tag
        # or unparseable data (note line) so a Sphinx-less Mythic keeps
        # wrapping exactly as before.
        # ------------------------------------------------------------------
        scan_gate = _truthy(inputs.get("scan_gate"))
        gate_note = ""
        if scan_gate:
            gate_note = (
                "scan_gate: no usable Sphinx:* scan tag on the inner payload "
                "- proceeding with wrap (fail-open)"
            )
            if inner_int_id:
                tag_row = None
                try:
                    tag_row = await mythic_client._query_latest_tag(
                        headers, inner_int_id, tagtype_prefix="Sphinx:"
                    )
                except Exception as exc:
                    logger.warning("scan_gate Sphinx tag query failed: %r", exc)
                if tag_row:
                    tag_data = _coerce_dict(tag_row.get("data"))
                    risk_level = str(tag_data.get("risk_level") or "").strip().lower()
                    tagtype_name = str(
                        ((tag_row.get("tagtype") or {}).get("name")) or ""
                    )
                    if risk_level in ("high", "critical"):
                        return _resp(
                            True,
                            f"Skipping wrap of {payload_uuid}: Sphinx scan "
                            f"verdict {risk_level!r} (tag {tagtype_name!r}) "
                            "is high/critical - scan_gate blocked the wrap.",
                        )
                    if risk_level:
                        gate_note = (
                            f"scan_gate: Sphinx tag {tagtype_name!r} risk_level "
                            f"{risk_level!r} is below the high/critical gate - wrapping"
                        )

        # ------------------------------------------------------------------
        # One createPayload + poll per formats entry.
        # ------------------------------------------------------------------
        lines = []
        if gate_note:
            lines.append(gate_note)
        ok_count = 0
        for entry in formats:
            preset_name, merged, filename, error = _resolve_entry(
                entry, global_overrides
            )
            if error is not None:
                lines.append(error)
                continue

            # No 'uuid' (sets -> unique collision), no 'c2_profiles'
            # (wrapper), no 'commands'.
            definition = {
                "payload_type": _WRAPPER_PAYLOAD_TYPE,
                "selected_os": inner_os,
                "filename": filename,
                "description": f"Erebus eventing {preset_name} wrap of {payload_uuid}",
                "wrapped_payload": payload_uuid,
                "build_parameters": [
                    {"name": k, "value": v} for k, v in merged.items()
                ],
            }

            started = time.monotonic()
            try:
                new_uuid, error = await mythic_client._create_payload(headers, definition)
                if error or not new_uuid:
                    lines.append(f"{preset_name}: error: {error or 'createPayload returned no uuid'}")
                    continue

                ok, phase, build_message, new_int_id = await mythic_client._poll_build(
                    headers, new_uuid, timeout
                )
                build_seconds = round(time.monotonic() - started, 1)

                if not ok:
                    lines.append(f"{preset_name}: error: build_phase {phase!r}: {build_message}")
                    continue

                if tag_artifacts:
                    tag_data = {
                        "preset": preset_name,
                        "inner_payload_uuid": payload_uuid,
                        "build_seconds": build_seconds,
                        "filename": filename,
                    }
                    # Tag BOTH the created artifact payload and the inner
                    # payload it was wrapped from.
                    try:
                        if new_int_id:
                            await mythic_client._tag_payload(headers, new_int_id, tag_data)
                        if inner_int_id:
                            await mythic_client._tag_payload(headers, inner_int_id, tag_data)
                    except Exception as tag_exc:
                        logger.warning("Tagging %s artifact failed: %r", preset_name, tag_exc)
                        lines.append(f"{preset_name}: success {new_uuid} (tagging failed: {tag_exc})")
                        ok_count += 1
                        continue

                lines.append(f"{preset_name}: success {new_uuid}")
                ok_count += 1

            except Exception as exc:
                logger.exception("wrap_payload entry %s failed", preset_name)
                lines.append(f"{preset_name}: error: {exc}")

        total = len(formats)
        lines.append(f"{ok_count}/{total} formats built")
        message = "\n".join(lines)
        return _resp(ok_count >= 1, message)

    except Exception as exc:
        logger.exception("wrap_payload failed")
        return _resp(False, f"Erebus eventing error: {exc}")


# ---------------------------------------------------------------------------
# Custom function: daedalus_ia_pipeline (Daedalus loader -> Erebus wrap)
# ---------------------------------------------------------------------------

_DAEDALUS_FUNCTION = "build_and_scan"

# Daedalus build_and_scan configuration inputs, forwarded verbatim (only the
# non-empty ones) alongside payload_uuid/mythic_api_token/timeout.
_DAEDALUS_CONFIG_KEYS = (
    "provider",
    "job",
    "language",
    "litterbox_url",
    "scan_type",
    "edr_profile",
    "obfuscation",
    "packer_preset",
    "packer_flags",
    "signing_profile",
    "pe_sanitise",
    "target_arch",
    "artifact_name",
)

# Provided-loader seam (WS-A builder.py params - names frozen; the builder
# workstream adds them, this code targets the frozen names).
_LOADER_SOURCE_PARAM = "0.1b Loader Source"
_LOADER_FILE_PARAM = "0.1c Provided Loader File"
_LOADER_SOURCE_PROVIDED = "Provided Loader"

# Daedalus build_and_scan output markers (it returns a message string, no
# structured payload): the uploaded loader artifact and the LitterBox verdict.
_FILE_ID_RE = re.compile(r"file_id=([0-9a-fA-F-]{36})")
_LITTERBOX_VERDICT_RE = re.compile(
    r"LitterBox:\s*(low|medium|high|critical)\s*risk", re.IGNORECASE
)


async def daedalus_ia_pipeline(
    msg: NewCustomEventingMessage,
) -> NewCustomEventingMessageResponse:
    """Wrap a shellcode payload into Erebus initial-access formats using a
    Daedalus loader. Consume-first (v2): wait for and reuse the loader
    artifact Daedalus' own auto_build workflow already produced (its
    source='daedalus' tag carries artifact_file_id plus the risk verdict),
    gate the wrap on the verdict (SCAN_THRESHOLD), and only build the loader
    inline via ``build_and_scan`` when the operator explicitly allows it
    (on_missing='build').
    """
    try:
        try:
            inputs = _resolve_inputs(msg)
        except ErebusApiTokenError as exc:
            logger.error("daedalus_ia_pipeline aborted: %s", exc)
            return _resp(False, str(exc))

        token = inputs.get("mythic_api_token") or ""
        if not token:
            return _resp(
                False,
                "mythic_api_token input missing - v4 workflows must declare "
                "a mythic.apitoken input with scopes: "
                "payload.read, payload.write, file.read, file.write, "
                "tag.read, tag.write, eventing.write.",
            )
        headers = {"Authorization": f"Bearer {token}"}

        payload_uuid = str(inputs.get("payload_uuid") or "").strip()
        if not payload_uuid:
            return _resp(
                False,
                "payload_uuid input missing - set it via the workflow input "
                "(env.uuid for payload_build_finish) or the manual run dialog.",
            )

        daedalus_container = (
            str(inputs.get("daedalus_container") or "").strip()
            or _DEFAULT_DAEDALUS_CONTAINER
        )
        daedalus_timeout = _parse_daedalus_timeout(inputs.get("daedalus_timeout"))
        threshold_rank = _parse_scan_rank(inputs.get("scan_threshold"))

        # ------------------------------------------------------------------
        # RE-ENTRANCY GUARD (same as wrap_payload): payload_build_finish
        # fires for this function's own artifacts too.
        # ------------------------------------------------------------------
        inner = await mythic_client._query_payload(headers, payload_uuid)
        if inner is None:
            return _resp(False, f"Payload {payload_uuid!r} not found in Mythic")

        reason = await _loop_guard_reason(headers, payload_uuid, inner)
        if reason:
            return _resp(
                True,
                f"Skipping daedalus_ia_pipeline for {payload_uuid}: {reason}.",
            )

        inner_os = str(inner.get("os") or "Windows")
        inner_int_id = inner.get("id")

        # ------------------------------------------------------------------
        # CONSUME-FIRST (v2): Daedalus' own container ships an auto_build
        # workflow that already triggers on payload_build_finish, runs its
        # build_and_scan and tags the source payload (source='daedalus';
        # the scan-phase tag data carries artifact_file_id AND the risk
        # verdict fields). Wait for that artifact and reuse it; only build
        # inline when the operator explicitly allows it (on_missing).
        # ------------------------------------------------------------------
        reuse_wait = _parse_reuse_wait(inputs.get("reuse_wait"))
        on_missing_raw = inputs.get("on_missing")
        on_missing = str(on_missing_raw or "").strip().lower() or _DEFAULT_ON_MISSING
        if on_missing not in _ON_MISSING_CHOICES:
            return _resp(
                False,
                f"Invalid on_missing value {on_missing_raw!r}: must be 'skip' "
                "or 'build' (input on_missing, env DAEDALUS_ON_MISSING).",
            )

        loader_file_id = ""
        verdict = ""
        loader_source = ""  # 'reused' (Daedalus' own build) or 'built' (inline)
        reuse_waited_s = 0.0

        if inner_int_id:
            reuse_started = time.monotonic()
            artifact = await mythic_client._wait_for_daedalus_artifact(
                headers, inner_int_id, reuse_wait
            )
            reuse_waited_s = round(time.monotonic() - reuse_started, 1)
            if artifact.get("file_id"):
                loader_file_id = str(artifact["file_id"])
                verdict = str(artifact.get("verdict") or "")
                loader_source = "reused"
                logger.info(
                    "daedalus_ia_pipeline: reusing Daedalus artifact %s for "
                    "%s (verdict=%r, waited %ss)",
                    loader_file_id, payload_uuid, verdict, reuse_waited_s,
                )

        if not loader_file_id and on_missing == "skip":
            logger.info(
                "daedalus_ia_pipeline: no Daedalus artifact for %s after %ss "
                "wait budget; on_missing=skip (no build invoked)",
                payload_uuid, reuse_wait,
            )
            return _resp(
                True,
                f"No Daedalus artifact available for payload {payload_uuid} "
                f"after the {reuse_wait}s wait budget (no source='daedalus' "
                "tag carrying artifact_file_id). Skipping the wrap - no "
                "createPayload was issued. Re-run the manual wrap later once "
                "Daedalus' own auto_build workflow has tagged its loader, or "
                "set DAEDALUS_ON_MISSING=build to build the loader inline.",
            )

        if not loader_file_id:
            # on_missing == 'build': the v1 inline flow, invoked on demand.

            # --------------------------------------------------------------
            # Invoke Daedalus build_and_scan (eventingInvokeCustomFunction
            # pattern; the step token is passed through via the inputs'
            # mythic_api_token key, exactly like Daedalus' own Sphinx
            # invoke).
            # --------------------------------------------------------------
            invoke_inputs = {
                "payload_uuid": payload_uuid,
                "mythic_api_token": token,
                "timeout": daedalus_timeout,
            }
            forwarded = []
            for key in _DAEDALUS_CONFIG_KEYS:
                val = inputs.get(key)
                if val not in (None, ""):
                    invoke_inputs[key] = val
                    forwarded.append(key)
            if forwarded:
                logger.info("Forwarded daedalus config inputs: %s", forwarded)

            logger.info(
                "daedalus_ia_pipeline: invoking %s/%s for %s (timeout=%ss)",
                daedalus_container, _DAEDALUS_FUNCTION, payload_uuid,
                daedalus_timeout,
            )
            result = await mythic_client._invoke_custom_function(
                headers, daedalus_container, _DAEDALUS_FUNCTION, invoke_inputs
            )
            status = str(result.get("status") or "")
            output = str(result.get("output") or "")
            error = str(result.get("error") or "")
            if status != "success":
                return _resp(
                    False,
                    f"Daedalus {daedalus_container!r}/{_DAEDALUS_FUNCTION} did "
                    f"not succeed (status={status!r}): "
                    f"{error or output or 'no error output'}",
                )
            loader_source = "built"

            # --------------------------------------------------------------
            # Parse the loader artifact file_id and the LitterBox verdict
            # out of the output string; fall back to the newest
            # 'daedalus'-sourced tag on the inner payload when the output
            # carries no file_id.
            # --------------------------------------------------------------
            file_match = _FILE_ID_RE.search(output)
            loader_file_id = file_match.group(1) if file_match else ""
            verdict_match = _LITTERBOX_VERDICT_RE.search(output)
            verdict = verdict_match.group(1).lower() if verdict_match else ""

            if not loader_file_id and inner_int_id:
                tag_row = await mythic_client._query_latest_tag(
                    headers, inner_int_id, source="daedalus"
                )
                tag_data = _coerce_dict((tag_row or {}).get("data"))
                fallback_id = str(tag_data.get("artifact_file_id") or "").strip()
                if fallback_id:
                    loader_file_id = fallback_id
                    logger.info(
                        "Loader file_id via daedalus tag fallback: %s",
                        loader_file_id,
                    )

            if not loader_file_id:
                return _resp(
                    False,
                    "Daedalus build_and_scan succeeded but no loader file_id "
                    "could be resolved (neither parsed from the output nor "
                    "found on a 'daedalus' tag of the inner payload). Raw "
                    "output:\n" + output,
                )

        # ------------------------------------------------------------------
        # SCAN THRESHOLD GATE: never wrap a hot loader. rank low<medium<
        # high<critical; 'none'/empty disables. A parsed verdict at or
        # above the threshold aborts before any createPayload.
        # ------------------------------------------------------------------
        verdict_rank = _SCAN_RANK.get(verdict, 0)
        if threshold_rank and verdict_rank >= threshold_rank:
            return _resp(
                False,
                f"Scan gate refused the wrap: Daedalus LitterBox verdict "
                f"{verdict!r} risk (rank {verdict_rank}) >= scan_threshold "
                f"rank {threshold_rank} - loader file_id={loader_file_id} NOT "
                "wrapped. Fix the loader's risk profile or raise SCAN_THRESHOLD.",
            )

        # ------------------------------------------------------------------
        # Wrap the provided loader (v1 machinery per formats entry). The
        # loader seam params win over any override so the wrapper always
        # consumes the Daedalus loader for this pipeline.
        # ------------------------------------------------------------------
        formats = _parse_formats(inputs.get("formats"))
        global_overrides = _parse_overrides(inputs.get("overrides"))
        tag_artifacts = _truthy(inputs.get("tag_artifacts"))
        timeout = _parse_timeout(inputs.get("timeout"))

        if loader_source == "reused":
            source_line = f"Loader source: reused Daedalus build {loader_file_id}"
            if reuse_wait > 0 and reuse_waited_s:
                source_line += f" (waited {reuse_waited_s}s for the artifact tag)"
            lines = [source_line]
        else:
            lines = [
                f"Loader source: built via Daedalus {_DAEDALUS_FUNCTION} "
                f"(container={daedalus_container!r})",
                f"Loader file_id: {loader_file_id}",
            ]
        if verdict:
            lines.append(f"LitterBox verdict: {verdict} risk")
        else:
            lines.append("LitterBox verdict: none parsed (scan gate not applicable)")

        ok_count = 0
        for entry in formats:
            preset_name, merged, filename, error = _resolve_entry(
                entry, global_overrides
            )
            if error is not None:
                lines.append(error)
                continue

            # Loader seam params applied LAST: they win over every override
            # so the wrapper always consumes the Daedalus loader here.
            merged[_LOADER_SOURCE_PARAM] = _LOADER_SOURCE_PROVIDED
            merged[_LOADER_FILE_PARAM] = loader_file_id

            # No 'uuid' (sets -> unique collision), no 'c2_profiles'
            # (wrapper), no 'commands'.
            definition = {
                "payload_type": _WRAPPER_PAYLOAD_TYPE,
                "selected_os": inner_os,
                "filename": filename,
                "description": (
                    f"Erebus eventing daedalus_ia_pipeline {preset_name} "
                    f"wrap of {payload_uuid}"
                ),
                "wrapped_payload": payload_uuid,
                "build_parameters": [
                    {"name": k, "value": v} for k, v in merged.items()
                ],
            }

            started = time.monotonic()
            try:
                new_uuid, create_error = await mythic_client._create_payload(
                    headers, definition
                )
                if create_error or not new_uuid:
                    lines.append(
                        f"{preset_name}: error: "
                        f"{create_error or 'createPayload returned no uuid'}"
                    )
                    continue

                ok, phase, build_message, new_int_id = await mythic_client._poll_build(
                    headers, new_uuid, timeout
                )
                build_seconds = round(time.monotonic() - started, 1)

                if not ok:
                    lines.append(
                        f"{preset_name}: error: build_phase {phase!r}: {build_message}"
                    )
                    continue

                if tag_artifacts:
                    tag_data = {
                        "preset": preset_name,
                        "inner_payload_uuid": payload_uuid,
                        "build_seconds": build_seconds,
                        "filename": filename,
                        "loader_file_id": loader_file_id,
                        "daedalus_container": daedalus_container,
                        "daedalus_scan_verdict": verdict or "not_scanned",
                    }
                    # Tag BOTH the created artifact payload and the inner
                    # payload it was wrapped from.
                    try:
                        if new_int_id:
                            await mythic_client._tag_payload(headers, new_int_id, tag_data)
                        if inner_int_id:
                            await mythic_client._tag_payload(headers, inner_int_id, tag_data)
                    except Exception as tag_exc:
                        logger.warning("Tagging %s artifact failed: %r", preset_name, tag_exc)
                        lines.append(
                            f"{preset_name}: success {new_uuid} (tagging failed: {tag_exc})"
                        )
                        ok_count += 1
                        continue

                lines.append(f"{preset_name}: success {new_uuid} (loader {loader_file_id})")
                ok_count += 1

            except Exception as exc:
                logger.exception("daedalus_ia_pipeline entry %s failed", preset_name)
                lines.append(f"{preset_name}: error: {exc}")

        total = len(formats)
        lines.append(f"{ok_count}/{total} formats built")
        message = "\n".join(lines)
        return _resp(ok_count >= 1, message)

    except Exception as exc:
        logger.exception("daedalus_ia_pipeline failed")
        return _resp(False, f"Erebus eventing error: {exc}")


# ---------------------------------------------------------------------------
# Workflow registration (Sphinx pattern)
# ---------------------------------------------------------------------------

_IMPORT_MUTATION = """
mutation ImportWorkflow($contents: String!, $filename: String!, $container_name: String!, $delete_old_version: Boolean) {
    eventingImportContainerWorkflow(
        contents: $contents,
        filename: $filename,
        container_name: $container_name,
        delete_old_version: $delete_old_version
    ) { status error eventgroup_id }
}
"""


async def _register_workflows(api_token: str) -> None:
    """Register every workflows/*.yaml via eventingImportContainerWorkflow.

    The token passed in is the v4 on_container_start token: scoped for
    startup work, expires after ~five minutes, used here only and never
    persisted.
    """
    headers = {"Authorization": f"Bearer {api_token}"}
    for yml in sorted(WORKFLOWS_DIR.glob("*.yaml")):
        contents = yml.read_text()
        variables = {
            "contents": contents,
            "filename": yml.name,
            "container_name": "erebus_eventing",
            "delete_old_version": True,
        }
        try:
            data = await mythic_client._gql(headers, _IMPORT_MUTATION, variables)
            result = data.get("eventingImportContainerWorkflow") or {}
            if result.get("status") == "success":
                logger.warning(
                    "Registered workflow %s (id=%s)", yml.name, result.get("eventgroup_id")
                )
            else:
                logger.error("Failed to register %s: %s", yml.name, result.get("error"))
        except Exception as exc:
            logger.error("Failed to register workflow %s: %r", yml.name, exc)


# ---------------------------------------------------------------------------
# Eventing class
# ---------------------------------------------------------------------------

async def check_wrappable(
    msg: ConditionalCheckEventingMessage,
) -> ConditionalCheckEventingMessageResponse:
    """Conditional gate for the auto workflows: skip the downstream steps
    (including the Daedalus build_and_scan step, which has no guard of its
    own) when the triggering payload is a wrapper artifact, already one of
    our artifacts, or cannot be resolved. Fail-closed in every path: an
    error here skips the steps rather than letting a wrapper artifact
    recurse the chain."""
    try:
        raw_inputs = getattr(msg, "Inputs", None) or getattr(msg, "inputs", None) or {}
        inputs = dict(raw_inputs)
        token = inputs.get("mythic_api_token") or ""
        if isinstance(token, dict):
            return ConditionalCheckEventingMessageResponse(
                Success=True,
                SkipStep=True,
                StdErr="check_wrappable: step token mint failed (dict, not string)",
                StdOut="check_wrappable: token unusable - skipping downstream steps",
            )
        payload_uuid = str(inputs.get("payload_uuid") or "").strip()
        if not token or not payload_uuid:
            return ConditionalCheckEventingMessageResponse(
                Success=True,
                SkipStep=True,
                StdOut=(
                    "check_wrappable: missing payload_uuid or "
                    "mythic_api_token - skipping downstream steps (fail-closed)"
                ),
            )
        headers = {"Authorization": f"Bearer {token}"}
        inner = await mythic_client._query_payload(headers, payload_uuid)
        if inner is None:
            return ConditionalCheckEventingMessageResponse(
                Success=True,
                SkipStep=True,
                StdOut=(
                    f"check_wrappable: payload {payload_uuid} not found - "
                    "skipping downstream steps (fail-closed)"
                ),
            )
        reason = await _loop_guard_reason(headers, payload_uuid, inner)
        if reason:
            return ConditionalCheckEventingMessageResponse(
                Success=True,
                SkipStep=True,
                StdOut=f"check_wrappable: {reason} - skipping downstream steps",
            )
        return ConditionalCheckEventingMessageResponse(
            Success=True,
            SkipStep=False,
            StdOut=f"check_wrappable: {payload_uuid} is wrappable",
        )
    except Exception as exc:
        logger.exception("check_wrappable failed")
        return ConditionalCheckEventingMessageResponse(
            Success=True,
            SkipStep=True,
            StdErr=str(exc),
            StdOut="check_wrappable errored - skipping downstream steps (fail-closed)",
        )


class ErebusEventing(Eventing):
    name = "erebus_eventing"
    description = "Automatically wrap built payloads into configurable initial-access artifacts"
    conditional_checks = [
        ConditionalCheckDefinition(
            Name="check_wrappable",
            Description=(
                "Loop guard for the auto workflows: skip downstream steps "
                "when the triggering payload is a wrapper artifact, already "
                "an Erebus eventing artifact, or unresolvable"
            ),
            Function=check_wrappable,
        ),
    ]
    custom_functions = [
        CustomFunctionDefinition(
            Name="wrap_payload",
            Description="Wrap a payload into configured Erebus initial-access formats via the erebus_wrapper payload type",
            Function=wrap_payload,
        ),
        CustomFunctionDefinition(
            Name="daedalus_ia_pipeline",
            Description="Build a loader via Daedalus from a shellcode payload, scan it, then wrap it into Erebus initial-access formats using the provided loader",
            Function=daedalus_ia_pipeline,
        ),
    ]

    async def on_container_start(
        self, message: ContainerOnStartMessage
    ) -> ContainerOnStartMessageResponse:
        # v4: this token is scoped for startup work (eventing imports) and
        # expires after five minutes. It is used for workflow registration
        # only and never persisted for step-runtime use.
        if message.APIToken:
            await _register_workflows(message.APIToken)
        return ContainerOnStartMessageResponse(ContainerName=self.name)
