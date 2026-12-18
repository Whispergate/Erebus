+++
title = "Erebus Eventing"
weight = 100
+++

Erebus Eventing (`erebus_eventing`) is the eventing component of the Erebus container. It watches the Mythic server for freshly built payloads and automatically wraps each one into ready-to-deliver initial-access artifacts through the `erebus_wrapper` payload type. Nothing about the wrapper's 209-parameter build surface changes: eventing drives it with preset build-parameter sets you configure in the workflow env block through the Mythic Eventing UI.

## The two workflows

Both workflows call the same custom function, `wrap_payload` on the `erebus_eventing` container.

- **Erebus Auto IA Wrap** (`auto_wrap.yaml`, trigger `payload_build_finish`): fires whenever any payload build finishes (`run_as: bot`, all payload types). Use it to turn every agent build into delivery artifacts with no operator action. The triggering payload's uuid is passed as `payload_uuid` (`env.uuid`).
- **Erebus Manual IA Wrap** (`manual_wrap.yaml`, trigger `manual`): run on demand from the Eventing UI. Set `PAYLOAD_UUID` in the run dialog to wrap one specific payload on command. Use it to re-wrap an existing payload after editing formats, or to wrap payloads built before the workflow was enabled.

## Configuration

Everything is set in the workflow `environment:` block (Eventing UI):

| key | default (auto / manual) | meaning |
|---|---|---|
| `FORMATS` | `[{"preset":"iso"},{"preset":"lnk"}]` / `[{"preset":"iso"}]` | JSON list of format entries, one artifact per entry |
| `OVERRIDES` | `{}` | JSON dict of build parameters merged into every entry |
| `TAG_ARTIFACTS` | `true` | tag created payloads with `Erebus: Auto IA` |
| `TIMEOUT` | `900` | per-build poll seconds |
| `PAYLOAD_UUID` | (manual only) | inner payload to wrap |

Each `FORMATS` entry has up to five keys (the v2 schema from Phase 3):

```json
{"preset": "qr", "container": "zip", "outer_transport": "7z", "filename": "verify.zip", "overrides": {"0.9k QR Code URL": "https://your-host/verify.zip"}}
```

- `preset` (required): one of the preset keys below.
- `container`: optional container alias (`iso`, `7z`, `zip`, `msi`, `electron`, `vhd`, `appinstaller`), see Phase 3.
- `outer_transport`: optional outer transport alias (`iso`, `vhd`, `zip`, `7z`), see Phase 3; omit for `None`.
- `filename`: the artifact name registered in Mythic; defaults per preset (see table).
- `overrides`: build parameters applied to this entry only.

Build parameters merge in this order, last write wins: preset defaults, then the entry's `container` overlay, then `outer_transport`, then global `OVERRIDES`, then the entry's own `overrides`. Override values are exact `erebus_wrapper` build-parameter names (`"0.9 Trigger Type"`, `"3.0 Container Type"`, and so on).

## Presets

The v1 presets are the Windows shellcode-loader chain (`Windows` / `Loader` / `Shellcode Loader` / `x64`) plus one trigger type and its container defaults. Phase 3 below widens the namespace to the full matrix: every Windows, Linux, and macOS trigger, the maldoc family, container aliases, and the composites.

| preset | default filename | builds |
|---|---|---|
| `iso` | `payload.iso` | LNK trigger with pdf icon inside an ISO container, the classic ISO/LNK Mark-of-the-Web bypass chain |
| `msi` | `installer.zip` | self-extracting MSI trigger that drops and runs the loader, inside the default Zip container |
| `lnk` | `invoice.zip` | bare LNK trigger (`invoice.pdf.lnk`) with pdf icon inside the default Zip container |
| `onenote` | `onenote.zip` | OneNote trigger; artifact is a ZIP containing `build_onenote.bat` |
| `chm` | `document.zip` | CHM trigger executing the trigger binary and command |
| `maldoc` | `maldoc.zip` | VBA-laden `xlsm` created from scratch (`Create New`), AutoOpen trigger, obfuscated VBA |
| `html_smuggling` | `document.zip` | base64 HTML smuggling page (`document.html`) embedding the loader |
| `qr` | `verify.zip` | QR-code trigger; the QR encodes `0.9k QR Code URL` |

## Caveats

- **`qr`**: `0.9k QR Code URL` defaults to a Microsoft login placeholder. The trigger only produces the QR/HTML page (`verify.html`); you host the smuggled artifact and override the URL per formats entry.
- **`onenote`**: the artifact is a ZIP containing `build_onenote.bat`. Run that batch file on a Windows host with OneNote installed to produce `document.one`. `0.9a Trigger Binary` / `0.9b Trigger Command` are reused as the attachment name and note title.
- **`maldoc`**: uses `0.9a MalDoc Type: Create New`, so no `0.9b Excel Source File` upload is involved. Building `xlsm`/`xlam` needs `openpyxl` inside the container; a missing dependency surfaces as a per-entry build error, not a silent failure.
- **Upload-type parameters** (`0.9b Excel Source File`, `4.2 ISO Backdoor File`, `5.4 MSI Backdoor File`, `6.5 Codesign Cert`, `0.13 Decoy File`, custom icons, and similar) are deliberately absent from presets because they need operator file uploads. Supply them through a formats-entry `overrides` block when required.

## Re-entrancy

`payload_build_finish` also fires for the artifacts `wrap_payload` itself creates. Before building anything, the function queries the trigger payload's payload type and skips payloads whose type is a wrapper (`wrapper` set) or whose type name ends in `_wrapper` (`erebus_wrapper` output never re-triggers wrapping). Wrapper payloads and manual runs against wrapper artifacts exit as a clean skip, not an error.

## Step token

Both workflows declare the scoped step token in v4 object form:

```yaml
mythic_api_token:
    type: mythic.apitoken
    scopes:
        - payload.read
        - payload.write
        - file.read
        - tag.read
        - tag.write
```

These are the minimal scopes `wrap_payload` needs: `payload.write` for `createPayload` (write implies read in v4), `tag.read`/`tag.write` for the `Erebus: Auto IA` tagging, `file.read` for payload file metadata. If Mythic fails to mint the token the raw `{type, scopes}` object reaches the function, which refuses to run rather than building a Bearer header from a dict repr. Do not use the legacy scalar `mythic_api_token: <string>` shorthand.

## Registration

Workflows are registered on container start through `eventingImportContainerWorkflow` with the scoped five-minute startup token, which is used for registration only and never persisted. Mythic stores workflow definitions in its database: editing a `workflows/*.yaml` file does nothing until the container restarts or you re-upload the workflow through the Eventing UI.

## Phase 2: Daedalus loader pipeline and operator workflows

Phase 2 adds a Daedalus loader pipeline, three operator workflows on top of the two v1 ones, and two presets.

### The Provided Loader seam

The `erebus_wrapper` builder gains two parameters (group `2 - Windows Loader`, visible when the chain is Main Payload Type = Loader and Loader Type = Shellcode Loader on a Windows payload; the OS itself comes from native v4 selection and the group is gated via `supported_os = [Windows]`):

- `0.1b Loader Source`: `Erebus Loader` (default) or `Provided Loader`. With `Provided Loader`, the builder skips its own loader compile and consumes a loader binary you supply.
- `0.1c Provided Loader File`: the loader file. The build fetches its bytes, verifies the MZ magic (rejecting non-PE files with a build error), and writes it into the payload directory. Everything downstream (codesigning, triggers, containers) consumes it unchanged.

In the wrapper UI the effect is simple: leave `Loader Source` at `Erebus Loader` and the build behaves exactly as before. Switch to `Provided Loader` and upload a file to inject a Daedalus-built loader without recompiling. The eventing function `daedalus_ia_pipeline` sets these two parameters for you (see below), so the manual path is for one-off loader builds.

### Daedalus workflows

Both call `daedalus_ia_pipeline` (v2, consume-first) on the `erebus_eventing` container: the pipeline consumes the Daedalus loader artifact tagged on the source payload when one exists, otherwise falls back to building and LitterBox-scanning a loader, then Erebus wraps that loader into the configured initial-access formats with `Loader Source = Provided Loader` and the scanned loader file.

- **Erebus Daedalus Loader Auto Wrap** (`daedalus_loader_wrap.yaml`, trigger `payload_build_finish`): waits for the loader artifact Daedalus's own `auto_build` workflow tags onto the fresh payload (`DAEDALUS_REUSE_WAIT`), then wraps it; no duplicate CI build, and a clean gated skip when no Daedalus build exists (`DAEDALUS_ON_MISSING: skip`).
- **Erebus Daedalus Loader Manual Wrap** (`daedalus_manual_wrap.yaml`, trigger `manual`): consumes an existing Daedalus build for a payload you pick when present, otherwise builds one on demand (`DAEDALUS_ON_MISSING: build`). Set `PAYLOAD_UUID` in the run dialog.

Everything Daedalus-related is configured in the workflow `environment:` block; each key maps to one `daedalus_ia_pipeline` input:

| env key | function input | meaning |
|---|---|---|
| `FORMATS` / `OVERRIDES` / `TAG_ARTIFACTS` / `TIMEOUT` | `formats` / `overrides` / `tag_artifacts` / `timeout` | same as v1: the wrap formats applied to the built loader |
| `DAEDALUS_CONTAINER` | `daedalus_container` | Daedalus container name (default `daedalus`) |
| `PROVIDER` / `JOB` / `LANGUAGE` | `provider` / `job` / `language` | Daedalus build source (default `jenkins` / none / `c-mingw`) |
| `LITTERBOX_URL` | `litterbox_url` | LitterBox instance for the scan |
| `SCAN_TYPE` / `EDR_PROFILE` | `scan_type` / `edr_profile` | what to scan against (default `all`) |
| `OBFUSCATION` / `PACKER_PRESET` / `PACKER_FLAGS` | `obfuscation` / `packer_preset` / `packer_flags` | Daedalus loader obfuscation (default `calypso`) |
| `SIGNING_PROFILE` / `PE_SANITISE` / `TARGET_ARCH` | `signing_profile` / `pe_sanitise` / `target_arch` | signing and PE hygiene (default `none` / `true` / `amd64`) |
| `ARTIFACT_NAME` / `DAEDALUS_TIMEOUT` | `artifact_name` / `daedalus_timeout` | output name and per-build poll seconds (default 600) |
| `SCAN_THRESHOLD` | `scan_threshold` | risk gate, see below (default `none` = off) |
| `DAEDALUS_REUSE_WAIT` | `reuse_wait` | consume-first poll: seconds to wait for the source payload's newest daedalus tag to carry `data.artifact_file_id` before invoking anything; `0` = single immediate check (default `900` auto / `30` manual) |
| `DAEDALUS_ON_MISSING` | `on_missing` | missing-artifact policy: `skip` = clean gated no-op wrap (auto default); `build` = fall back to invoking the Daedalus build_and_scan chain as before (manual default) |

The Daedalus workflows need the widest step token: `payload.read, payload.write, file.read, file.write, tag.read, tag.write, eventing.write` (the union of what Erebus and Daedalus need).

### The scan gate

Both `SCAN_THRESHOLD` (Daedalus pipeline) and the `scan_gate` input on `wrap_payload` (Sphinx pipeline) abort the wrap before any artifact is built when the scan verdict is bad. Risk ranks `low < medium < high < critical`. `SCAN_THRESHOLD` aborts at or above the configured level; `none` disables the gate. `scan_gate` skips the wrap when the Sphinx verdict on the payload is `high` or `critical`.

### The consume-first gate (v2)

`daedalus_ia_pipeline` v2 does not duplicate Daedalus's CI build. Daedalus's own container ships an `auto_build` workflow that already triggers on `payload_build_finish` and runs the Daedalus CI loader build, tagging the source payload with the artifact file id and scan verdict; the Erebus auto wrap polls the source payload's newest daedalus tag for `data.artifact_file_id` (`DAEDALUS_REUSE_WAIT`; `0` is a single immediate check) and wraps that artifact, skipping as a clean gated no-op when no Daedalus build exists (`DAEDALUS_ON_MISSING: skip`). The manual workflow consumes an existing build when present and otherwise builds on demand (`DAEDALUS_ON_MISSING: build`). Two dependencies to note: the tag only appears when Daedalus is configured with `LITTERBOX_URL` (its scan phase is what tags `artifact_file_id`), and Daedalus's `auto_build` currently has no re-entrancy guard of its own and also fires on wrapper artifacts; the fix is `trigger_data.payload_types` on their side, in the Daedalus repo, not patched here.

### full_matrix and phishing_kit

Two new presets, both on the v1 Windows shellcode-loader base chain:

- `full_matrix` (`full_matrix.yaml`, manual): sets `0.0g Build All Configurations` true. One build compiles every trigger x container variant into a single master `erebus_all_configs.zip`; the trigger/container selections are ignored, so the preset sets no trigger type. This is the delivery-mechanism validation pass: run it once per payload to confirm every chain builds, not per engagement. It is the expensive build; `TIMEOUT` defaults to `1800` in the workflow.
- `phishing_kit` (`phishing_kit.yaml`, manual): HTML-smuggling trigger plus `7.0 Generate Redirector Configs`, `8.0 Generate Decoy Document`, and `9.0 Generate Phishing Page` all true. One build yields the IA artifact plus the Apache/Nginx/Caddy/Terraform redirector configs, a decoy document, and the phishing page kit (HTML + capture backend). The 7.x/8.x/9.x config parameters sit at their builder defaults; several are placeholders you must override per formats entry: `7.1 Redirector Team Server URL` (`https://10.0.0.5:8443`), `7.2 Redirector Public Domain` (`cdn.example.com`), `8.2 Decoy Company Name` / `9.2 Phishing Org Name` (`Acme Corporation`), `9.3 Phishing Domain` (`acme.com`), `9.4 Phishing Redirect URL` (`https://www.office.com`). `9.5 GoPhish Webhook` defaults to empty: set it to also POST captured credentials into a GoPhish campaign.

### scan_gated_wrap

**Erebus Scan-Gated Auto Wrap** (`scan_gated_wrap.yaml`, trigger `payload_build_finish`) is the two-step Sphinx variant: step 1 runs the LitterBox scan through the Sphinx container (`scan_payload`, container `sphinx`, function `execute_script`, driven by `LITTERBOX_URL` / `SCAN_TYPE` / `TIMEOUT`); step 2 is the ordinary `wrap_payload` with `scan_gate: 'true'`, `depends_on: scan_payload`. Sphinx must be installed in the Mythic instance for step 1 to resolve. The wrap is skipped (clean gate, not an error) when the verdict is `high` or `critical`.

### File reuse caveat

In one run, every formats entry reuses the same loader file (`file_id`) across multiple `createPayload` calls: the Daedalus pipeline injects the scanned loader into each format entry, and any preset reuses uploaded file params per entry. Historically this file-id reuse has crashed the Mythic server on another agent. It cannot be verified without a live Mythic; if a multi-format run fails server-side, reduce the run to one format per execution and loop the workflow instead.

## Phase 3: full format matrix

Phase 3 makes every IA method the wrapper supports reachable from the eventing component: one preset per trigger on every operating system, plus orthogonal container and outer-transport keys on each formats entry. The preset namespace below is the frozen contract; `builder.py` and its plugins stay the authority for parameter and choice spellings.

### Trigger presets

Windows triggers get bare lowercase preset names, one per `0.9 Trigger Type`. Linux and macOS triggers are OS-prefixed to keep the namespace collision-free. Default filenames (`PRESET_FILENAMES` gains an entry per new preset) match each trigger's actual output extension: `.lnk`, `.hta`, `.url`, `.search-ms`, `.udl`, `.inf` (CMSTP), `.sct` (Regsvr32), `.xsl`, `.vsix`, `.one` (OneNote), `.sh`, `.command`, `.scpt`, `.pkg`, `.dmg`, `.xlsm`, and so on.

#### Windows (23, `0.9 Trigger Type`)

| preset | trigger | artifact |
|---|---|---|
| `lnk` | LNK | `.lnk` shortcut |
| `bat` | BAT | batch script |
| `msi` | MSI | MSI installer |
| `msc` | MSC | saved console |
| `html` | HTML | HTML smuggling page |
| `clickfix` | ClickFix | copy/paste prompt page |
| `hta` | HTA | `.hta` HTML application |
| `url` | URL | `.url` internet shortcut |
| `js` | JS | JavaScript dropper |
| `chm` | CHM | compiled HTML Help |
| `svg` | SVG | SVG image trigger |
| `html_encrypted` | HTML-Encrypted | encrypted HTML page |
| `html_geofenced` | HTML-Geofenced | geofenced HTML page |
| `searchms` | SearchMS | `.search-ms` query file |
| `udl` | UDL | `.udl` data-link file |
| `qr` | QR | QR code page |
| `appdomain` | AppDomain | .NET AppDomain trigger |
| `vscode` | VSCode | `.vsix` extension |
| `onenote` | OneNote | deferred `build_onenote.bat` zip |
| `cmstp` | CMSTP | `.inf` |
| `regsvr32` | Regsvr32 | `.sct` scriptlet |
| `xsl` | XSL | `.xsl` stylesheet |
| `installutil` | InstallUtil | InstallUtil runner |

#### Linux (4, `0.9-L Linux Trigger Type`)

| preset | trigger | artifact |
|---|---|---|
| `linux_bash` | Bash | `.sh` script |
| `linux_desktop` | Desktop | `.desktop` launcher |
| `linux_html` | HTML | HTML smuggling page |
| `linux_qr` | QR | QR code page |

#### macOS (8, `0.9-M macOS Trigger Type`)

| preset | trigger | artifact |
|---|---|---|
| `mac_command` | Command | `.command` script |
| `mac_applescript` | AppleScript | `.scpt` |
| `mac_pkg` | PKG | `.pkg` installer |
| `mac_appbundle` | AppBundle | application bundle |
| `mac_appbundle_adhoc` | AppBundle-AdHoc | ad-hoc signed application bundle |
| `mac_dmg` | DMG | `.dmg` disk image |
| `mac_html` | HTML | HTML smuggling page |
| `mac_qr` | QR | QR code page |

The bare `html` preset is the Windows HTML trigger; `linux_html` and `mac_html` are the same trigger under their own OS prefix.

OS selection is native v4: no preset sets a target OS parameter. Eventing takes the OS from the inner payload via the createPayload payloadDefinition's `selected_os`, so a `linux_*` preset wrapping a Linux shellcode payload sets the Linux parameter set automatically (and `mac_*` MacOS; bare presets Windows).

### maldoc family

`0.9 Create MalDoc` crosses with `0.9p MalDoc Output Format`:

| preset | builds |
|---|---|
| `maldoc` | `0.9p = xlsm` (default; the v1 preset unchanged) |
| `maldoc_xlsx` | `xlsx` |
| `maldoc_xlam` | `xlam` |
| `maldoc_docm` | `docm` |
| `maldoc_doc` | `doc` |
| `maldoc_pptm` | `pptm` |
| `maldoc_ppam` | `ppam` |
| `maldoc_remote_template` | `docx` remote template |
| `vba_module` | `VBA Module Only` mode |
| `maldoc_matrix` | `Build Matrix` mode (all eight output formats) |

### Legacy and composite presets

| preset | meaning |
|---|---|
| `iso` | v1 composite unchanged: `lnk` trigger inside an ISO container |
| `html_smuggling` | alias of `html` |
| `full_matrix` | Phase 2: `0.0g Build All Configurations` master zip |
| `phishing_kit` | Phase 2: html trigger plus the 7.x/8.x/9.x phishing kit |

`msi` keeps its v1 semantics: it is the bare MSI trigger preset in the Windows table above.

### Container and outer transport keys

Formats entries gain two orthogonal keys (the v2 entry schema):

```json
{"preset": "hta", "container": "iso", "outer_transport": "7z", "filename": "invoice.iso", "overrides": {}}
```

- `container`: a lowercase alias from `presets.CONTAINERS`, mapped to its `3.0 Container Type` value plus that container's defaults (volume ID and autorun flag for `iso`, compression level for `zip`/`7z`, MSI fields, Electron arch), mirroring the v1 iso composite.
- `outer_transport`: a lowercase alias from `presets.OUTER_TRANSPORT`, mapped to `3.0T Outer Transport`; omit the key for `None`.

| container alias | `3.0 Container Type` |
|---|---|
| `iso` | ISO |
| `7z` | 7z |
| `zip` | Zip |
| `msi` | MSI |
| `electron` | Electron |
| `vhd` | VHD |
| `appinstaller` | AppInstaller |

| outer transport alias | `3.0T Outer Transport` |
|---|---|
| `iso` | ISO |
| `vhd` | VHD |
| `zip` | ZIP |
| `7z` | 7z |

An unknown `container` or `outer_transport` value errors that one formats entry; the rest of the run continues.

### Merge order (v2)

Build parameters merge in this order, last write wins, identically on `wrap_payload` and `daedalus_ia_pipeline`:

1. preset defaults
2. the entry's `container` overlay
3. the entry's `outer_transport`
4. global `OVERRIDES`
5. the entry's own `overrides`
6. on the Daedalus pipeline only, the provided-loader parameters (`0.1b Loader Source = Provided Loader`, `0.1c Provided Loader File = <file_id>`)

### What stays in entry overrides

Loader-chain variation (VM Loader, ClickOnce, the dll/xll loader format, x86 targets, Hijack) is entry-override territory, not preset territory: presets pin each OS's default loader chain plus the trigger, nothing more. File-upload parameters stay out of preset scope entirely (VSCode and Electron icons, `0.9b Excel Source File`, `4.2 ISO Backdoor File`, `5.4 MSI Backdoor File`, the Hijack DLL, XLL ingest): supply them per entry through `overrides`.