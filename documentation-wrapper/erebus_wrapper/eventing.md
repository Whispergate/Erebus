+++
title = "Eventing"
weight = 105
+++

The Erebus container ships an eventing component, **`erebus_eventing`**, that automates initial-access packaging. Instead of walking the payload creation dialog for every delivery format, you configure a workflow once and Mythic wraps freshly built payloads (or an existing payload on demand) into ready-to-deliver artefacts.

Both eventing workflows and the manual payload dialog share the same `erebus_wrapper` payload type, so every build parameter, plugin, and OPSEC control documented in the rest of this section applies identically.

## Custom functions

| Function | Purpose |
|---|---|
| `wrap_payload` | Wraps a payload UUID into configured Erebus IA formats. Optional `scan_gate` input skips the wrap when the latest Sphinx verdict on the payload is high or critical. |
| `daedalus_ia_pipeline` | Wraps a Daedalus-built loader into configured IA formats via the Provided Loader seam. In the shipped workflows the loader comes from the `build_and_scan` step that runs just before it; the function reads the loader artifact file id and scan verdict from the payload's daedalus tag. |

`daedalus_ia_pipeline` is the wrap half of the Daedalus chain. The build half is a `build_and_scan` workflow step on the `daedalus` container, exactly like the Sphinx step in the scan-gated workflow; both containers must be installed in the same Mythic instance.

## Workflows

| Workflow | Trigger | What it does |
|---|---|---|
| `Erebus Auto IA Wrap` (`auto_wrap`) | `payload_build_finish` | Wraps every newly built payload into the formats in `FORMATS`. Wrapper payload types are skipped automatically (re-entrancy guard). |
| `Erebus Manual IA Wrap` (`manual_wrap`) | `manual` | Same, for a payload UUID you supply in `PAYLOAD_UUID`. |
| `Erebus Daedalus Loader Auto Wrap` (`daedalus_loader_wrap`) | `payload_build_finish` | Two steps: Daedalus's `build_and_scan` builds, uploads, and LitterBox-scans the loader; the wrap step behind it consumes that artifact and wraps it. A failed build gates the wrap off. |
| `Erebus Daedalus Manual Wrap` (`daedalus_manual_wrap`) | `manual` | The same two-step chain on demand, for a payload UUID you supply in `PAYLOAD_UUID`. |
| `Erebus Full Delivery Matrix` (`full_matrix`) | `manual` | One build with `0.0g Build All Configurations` enabled: every trigger and container variant in a single `erebus_all_configs.zip`. Validation pipeline for all delivery mechanisms at once. |
| `Erebus Phishing Kit` (`phishing_kit`) | `manual` | One build producing the IA artefact plus the phishing page, redirector configs, and decoy document (params 7.x, 8.x, 9.x). |
| `Erebus Scan-Gated Auto Wrap` (`scan_gated_wrap`) | `payload_build_finish` | Two steps: Sphinx scans the fresh payload through LitterBox, then `wrap_payload` runs with `scan_gate: true` and skips the wrap on a high or critical verdict. Requires Sphinx. |

## Configuration surface

Workflow behaviour is the environment block in the workflow YAML, editable from the Mythic Eventing UI. Every value is a string.

### Wrap workflows (`auto_wrap`, `manual_wrap`, `full_matrix`, `phishing_kit`, `scan_gated_wrap`)

| Key | Meaning |
|---|---|
| `FORMATS` | JSON list of format entries (schema v2): `[{"preset":"hta","container":"iso","outer_transport":"7z"}]`. `preset` is required; `container`, `outer_transport`, `filename`, and `overrides` are optional. |
| `OVERRIDES` | JSON dict merged into every entry (merge order: preset, `container` overlay, `outer_transport`, `OVERRIDES`, then entry `overrides`). |
| `TAG_ARTIFACTS` | `true` tags created payloads with `Erebus: Auto IA`. |
| `TIMEOUT` | Per-build poll timeout in seconds. |
| `PAYLOAD_UUID` | Manual workflows: the payload to wrap. |

### Daedalus pipelines (`daedalus_loader_wrap`, `daedalus_manual_wrap`)

Both workflows are two-step chains (the scan-gated pattern): step 1 is Daedalus's own `build_and_scan` on the `daedalus` container, step 2 is `daedalus_ia_pipeline` on `erebus_eventing` behind `depends_on`. The environment block holds both halves' keys.

Step 1 keys, mirroring Daedalus's own `auto_build` workflow:

| Key | Maps to build_and_scan input |
|---|---|
| `PROVIDER`, `JOB`, `JENKINS_URL`, `JENKINS_USER`, `JENKINS_TOKEN` | `provider`, `job`, CI credentials |
| `LANGUAGE`, `OUTPUT_FORMAT` | `language`, `output_format` (default `c-mingw`, `exe`) |
| `OBFUSCATION`, `CALYPSO_MODE` | `obfuscation`, `calypso_mode` (default `calypso`) |
| `PACKER_PRESET`, `PACKER_FLAGS`, `SIGNING_PROFILE`, `PE_SANITISE`, `TARGET_ARCH` | loader build options |
| `LITTERBOX_SCAN`, `LITTERBOX_URL`, `SCAN_TYPE` | `litterbox_scan`, `litterbox_url`, `scan_type` |
| `OPERATOR_ID`, `CAMPAIGN_TAG` | `operator_id`, `campaign_tag` |
| `TIMEOUT` | `timeout`: build poll seconds (default `600`) |

Step 2 keys, the Erebus wrap:

| Key | Meaning |
|---|---|
| `FORMATS`, `OVERRIDES`, `TAG_ARTIFACTS` | Same as the wrap workflows. |
| `WRAP_TIMEOUT` | Per-build poll seconds for the wrap step. |
| `SCAN_THRESHOLD` | Abort the wrap when the Daedalus scan verdict reaches this level (`low`, `medium`, `high`, `critical`; `none` disables the gate). |
| `DAEDALUS_REUSE_WAIT` | Seconds to wait for the build step's artifact tag; `0` (default) is a single immediate check, which is enough because the build step has already completed. |
| `DAEDALUS_ON_MISSING` | `skip` (default): a failed or absent build gates the wrap off with a clean message, never a rebuild. `build` is the standalone fallback that invokes the Daedalus chain itself; the shipped workflows do not use it. |

### Presets

Every IA method the wrapper supports is reachable as a preset: one preset per trigger on each operating system, the maldoc family, container aliases, and the legacy composites. Each preset pins its OS default loader chain plus the trigger, and only build parameters that need no operator file upload. Anything needing a file upload (Excel source files, custom icons, certificates, backdoor files, the Hijack DLL, XLL ingest) must come through entry `overrides`.

#### Windows trigger presets (`0.9 Trigger Type`, bare lowercase)

| Preset | Trigger | Artifact |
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
| `qr` | QR | QR code page (override `0.9k QR Code URL`) |
| `appdomain` | AppDomain | .NET AppDomain trigger |
| `vscode` | VSCode | `.vsix` extension (icons via overrides) |
| `onenote` | OneNote | deferred build: zip containing `build_onenote.bat` |
| `cmstp` | CMSTP | `.inf` |
| `regsvr32` | Regsvr32 | `.sct` scriptlet |
| `xsl` | XSL | `.xsl` stylesheet |
| `installutil` | InstallUtil | InstallUtil runner |

#### Linux trigger presets (`0.9-L Linux Trigger Type`, `linux_` prefixed)

| Preset | Trigger | Artifact |
|---|---|---|
| `linux_bash` | Bash | `.sh` script |
| `linux_desktop` | Desktop | `.desktop` launcher |
| `linux_html` | HTML | HTML smuggling page |
| `linux_qr` | QR | QR code page (override `0.9k QR Code URL`) |

#### macOS trigger presets (`0.9-M macOS Trigger Type`, `mac_` prefixed)

| Preset | Trigger | Artifact |
|---|---|---|
| `mac_command` | Command | `.command` script |
| `mac_applescript` | AppleScript | `.scpt` |
| `mac_pkg` | PKG | `.pkg` installer |
| `mac_appbundle` | AppBundle | application bundle |
| `mac_appbundle_adhoc` | AppBundle-AdHoc | ad-hoc signed application bundle |
| `mac_dmg` | DMG | `.dmg` disk image |
| `mac_html` | HTML | HTML smuggling page |
| `mac_qr` | QR | QR code page (override `0.9k QR Code URL`) |

The bare `html` preset is the Windows HTML trigger; `linux_html` and `mac_html` are the same trigger under their own OS prefix.

#### MalDoc family (`0.9 Create MalDoc` / `0.9p MalDoc Output Format`)

| Preset | Output format |
|---|---|
| `maldoc` | `xlsm` (default; v1 semantics unchanged) |
| `maldoc_xlsx` | `xlsx` |
| `maldoc_xlam` | `xlam` |
| `maldoc_docm` | `docm` |
| `maldoc_doc` | `doc` |
| `maldoc_pptm` | `pptm` |
| `maldoc_ppam` | `ppam` |
| `maldoc_remote_template` | `docx` remote template |
| `vba_module` | VBA Module Only |
| `maldoc_matrix` | Build Matrix |

#### Legacy and composite presets

| Preset | Meaning |
|---|---|
| `iso` | v1 composite: `lnk` trigger inside an ISO container |
| `html_smuggling` | alias of `html` |
| `full_matrix` | `0.0g Build All Configurations`: every trigger and container variant in one master zip |
| `phishing_kit` | HTML trigger plus phishing page, redirector configs, and decoy document (params 7.x, 8.x, 9.x) |

`msi` sits in the Windows trigger table because it is the bare MSI trigger preset; its v1 meaning carries over unchanged.

#### Containers and outer transport

Format entries accept two orthogonal keys on top of the preset. `container` selects a `3.0 Container Type` value plus that container's defaults (volume ID and autorun flag for `iso`, compression level for `zip` and `7z`, MSI fields, Electron arch, and so on). `outer_transport` selects a `3.0T Outer Transport` value; omit the key for `None`.

| Container alias | `3.0 Container Type` |
|---|---|
| `iso` | ISO |
| `7z` | 7z |
| `zip` | Zip |
| `msi` | MSI |
| `electron` | Electron |
| `vhd` | VHD |
| `appinstaller` | AppInstaller |

| Outer transport alias | `3.0T Outer Transport` |
|---|---|
| `iso` | ISO |
| `vhd` | VHD |
| `zip` | ZIP |
| `7z` | 7z |

An unknown `container` or `outer_transport` value errors that one entry; the remaining entries in the run still build.

#### Format entry schema (v2)

```json
{"preset": "hta", "container": "iso", "outer_transport": "7z", "filename": "invoice.iso", "overrides": {}}
```

| Key | Required | Meaning |
|---|---|---|
| `preset` | yes | one of the preset keys above |
| `container` | no | container alias (see table) |
| `outer_transport` | no | outer transport alias (see table) |
| `filename` | no | artifact name registered in Mythic; defaults per preset |
| `overrides` | no | build parameters applied to this entry only |

Build parameters merge in this order, later wins: preset defaults, `container` overlay, `outer_transport`, global `OVERRIDES`, the entry's own `overrides`, and on `daedalus_ia_pipeline` the provided-loader parameters (`0.1b Loader Source`, `0.1c Provided Loader File`) last. The same order applies to `wrap_payload` and `daedalus_ia_pipeline`.

Loader-chain variation is entry-override territory, not preset territory: VM Loader, ClickOnce, the dll/xll loader format, x86 targets, and Hijack stay in `overrides`. Presets pin the OS default loader chain plus the trigger, nothing more.

## Provided Loader seam

`daedalus_ia_pipeline` sets `0.1b Loader Source = Provided Loader` and `0.1c Provided Loader File` to the Daedalus-built loader for every format entry. The same seam is available manually in the payload creation dialog: upload a pre-built loader PE and Erebus stages it as the payload, skipping the Shellcrypt pass and the in-house compile entirely. Code signing, containers, triggers, decoys, and persistence then apply to the provided binary as normal. The Mythic-wrapped shellcode payload is still required and is the payload Daedalus consumes.

## Notes and caveats

- Step API tokens use Mythic v4 object form with minimal per-step scopes; no daedalus-chain step requests `eventing.write` (workflow-step invocations are executed by the Mythic server, not via the invoke mutation).
- Workflow YAML edits only re-register on container restart, or when re-uploaded through the Eventing UI. Mythic stores workflow definitions in its database.
- The same loader `file_id` is reused across every format entry in one pipeline run. If the Mythic server rejects a file parameter reused across multiple payload builds, reduce the run to one format at a time.
- `scan_gated_wrap` fails open when no Sphinx tag exists yet: the wrap proceeds with a note. It only skips on an explicit high or critical verdict.
- An unknown `container` or `outer_transport` value on a formats entry fails that entry only; the rest of the run continues.
- OS selection is native v4: no preset sets a target OS parameter. The eventing path takes the OS from the inner payload via the createPayload payloadDefinition's `selected_os`, so a `linux_*` preset wrapping a Linux shellcode payload selects the Linux build automatically, `mac_*` MacOS, and the bare Windows presets Windows.
- The Daedalus workflows are gated behind their build step (the scan-gated pattern): step 1 runs Daedalus's own `build_and_scan`, and step 2 wraps only the artifact that step produced. If the build step fails, the wrap is a clean gated skip; the loader is never rebuilt inside the wrap step.
- Daedalus's own `Auto Build` workflow listens to the same `payload_build_finish` trigger; disable it in the Eventing UI while `daedalus_loader_wrap` is enabled, or every payload build triggers two CI loader builds. The wrap step finds the loader through the tag Daedalus's scan phase writes, so Daedalus must be configured with `LITTERBOX_URL`. Daedalus's `auto_build` also has no re-entrancy guard of its own and fires on wrapper artifacts; the fix is `trigger_data.payload_types` on their side, in the Daedalus repo, not patched here.
