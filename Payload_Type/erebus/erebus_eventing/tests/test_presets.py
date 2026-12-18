"""T1 preset checks: presets.py imported directly (stdlib only) and
cross-checked against a text parse of erebus_wrapper/erebus/builder.py.

builder.py carries CR bytes; parameters are quoted literals that never span
lines, so name/choice regexes on the decoded text are safe.
"""

# ---------------------------------------------------------------------------
# Phase 3 preset namespace (PLAN.md 'PHASE 3: full format matrix', frozen
# design). 49 keys total: 23 bare Windows trigger presets + 4 linux_* + 8
# mac_* + 10 maldoc-family presets + the 4 non-bare legacy composites
# (iso, html_smuggling, full_matrix, phishing_kit). The other v1/v2 legacy
# keys (msi, lnk, onenote, chm, maldoc, qr) already live inside the Windows
# bare set below and keep their v1/v2 semantics.
# ---------------------------------------------------------------------------

# Bare lowercase names: one preset per Windows '0.9 Trigger Type' choice.
WINDOWS_TRIGGER_PRESETS = {
    "lnk", "bat", "msi", "msc", "html", "clickfix", "hta", "url", "js",
    "chm", "svg", "html_encrypted", "html_geofenced", "searchms", "udl",
    "qr", "appdomain", "vscode", "onenote", "cmstp", "regsvr32", "xsl",
    "installutil",
}

# Linux triggers ('0.9-L Linux Trigger Type'), OS-prefixed to avoid
# collisions with the bare Windows names.
LINUX_PRESETS = {"linux_bash", "linux_desktop", "linux_html", "linux_qr"}

# macOS triggers ('0.9-M macOS Trigger Type'), OS-prefixed.
MAC_PRESETS = {
    "mac_command", "mac_applescript", "mac_pkg", "mac_appbundle",
    "mac_appbundle_adhoc", "mac_dmg", "mac_html", "mac_qr",
}

# MalDoc family: document builders that pin '0.8 Output Extension Source'
# to 'MalDoc' (plus '0.9 Create MalDoc' / '0.9p MalDoc Output Format')
# instead of being trigger artifacts.
MALDOC_FAMILY_PRESETS = {
    "maldoc", "maldoc_xlsx", "maldoc_xlam", "maldoc_docm", "maldoc_doc",
    "maldoc_pptm", "maldoc_ppam", "maldoc_remote_template", "vba_module",
    "maldoc_matrix",
}

# Legacy composite presets that are NOT bare Windows trigger names.
LEGACY_COMPOSITE_PRESETS = {"iso", "html_smuggling", "full_matrix", "phishing_kit"}

EXPECTED_PRESETS = (
    WINDOWS_TRIGGER_PRESETS
    | LINUX_PRESETS
    | MAC_PRESETS
    | MALDOC_FAMILY_PRESETS
    | LEGACY_COMPOSITE_PRESETS
)

# The 10 v1/v2 legacy keys must all survive the Phase 3 extension.
LEGACY_V1_V2_PRESETS = {
    "iso", "msi", "lnk", "onenote", "chm", "maldoc", "html_smuggling", "qr",
    # Phase 2 (PLAN.md PHASE 2 WS-C)
    "full_matrix", "phishing_kit",
}

# Phase 2 presets that deliberately carry NO '0.9 Trigger Type'
# ('0.0g Build All Configurations' compiles every trigger x container
# variant itself, so trigger selection is ignored).
TRIGGER_LESS_PRESETS = {"full_matrix"}

VERIFIED_TRIGGER_CHOICES = [
    "LNK", "BAT", "MSI", "MSC", "HTML", "ClickFix", "HTA", "URL", "JS",
    "CHM", "SVG", "HTML-Encrypted", "HTML-Geofenced", "SearchMS", "UDL",
    "QR", "AppDomain", "VSCode", "OneNote", "CMSTP", "Regsvr32", "XSL",
    "InstallUtil",
]

BUILDER = "Payload_Type/erebus/erebus_wrapper/erebus/builder.py"
PRESETS = "Payload_Type/erebus/erebus_eventing/presets.py"


def test_builder_parameter_count(builder_params):
    # 210 = the v1 209 + the two Phase 2 loader-seam params
    # ('0.1b Loader Source', '0.1c Provided Loader File') - the one Phase 4
    # deletion: the v4.0-native build drops the '0.0 Target OS' parameter
    # entirely (native OS selection comes from supported_os + selected_os).
    assert len(builder_params) == 210, (
        f"{BUILDER}: expected 210 BuildParameter blocks, parsed "
        f"{len(builder_params)}; either the wrapper grew or the parser broke"
    )
    assert "0.0 Target OS" not in builder_params, (
        f"{BUILDER}: the '0.0 Target OS' BuildParameter must be gone "
        "(Phase 4 v4-native OS selection); it still parses as a parameter"
    )
    for pname in ("0.1b Loader Source", "0.1c Provided Loader File"):
        assert pname in builder_params, (
            f"{BUILDER}: Phase 2 loader-seam parameter {pname!r} missing"
        )


def test_preset_keys(presets_module):
    keys = set(presets_module.PRESETS)
    assert keys == EXPECTED_PRESETS, (
        f"{PRESETS}: PRESETS keys must be exactly the 49-key Phase 3 set "
        f"(23 Windows triggers + 4 linux_* + 8 mac_* + 10 maldoc family + "
        f"iso/html_smuggling/full_matrix/phishing_kit); missing "
        f"{sorted(EXPECTED_PRESETS - keys)}, extra {sorted(keys - EXPECTED_PRESETS)}"
    )
    # Sub-assertion: every v1/v2 legacy key survives the Phase 3 extension
    # under its own name (back-compat, PLAN.md frozen design).
    assert LEGACY_V1_V2_PRESETS <= keys, (
        f"{PRESETS}: the 10 legacy v1/v2 keys must all survive, missing "
        f"{sorted(LEGACY_V1_V2_PRESETS - keys)}"
    )


def test_trigger_type_choices_in_builder(builder_params):
    choices = builder_params.get("0.9 Trigger Type", {}).get("choices")
    assert choices == VERIFIED_TRIGGER_CHOICES, (
        f"{BUILDER}: '0.9 Trigger Type' choices drifted from the verified "
        f"list (the eventing presets depend on it): {choices!r}"
    )


def test_every_preset_trigger_in_verified_choices(presets_module, builder_params):
    """Every preset pins an OS-appropriate ignition choice (Phase 3).

    - Windows bare + legacy trigger composites pin '0.9 Trigger Type'
      (verified against the 23-choice builder list).
    - linux_* presets pin '0.9-L Linux Trigger Type' (4 choices).
    - mac_* presets pin '0.9-M macOS Trigger Type' (8 choices).
    - maldoc-family presets are document builders: they pin
      '0.8 Output Extension Source': 'MalDoc' instead of a trigger artifact.
    - full_matrix stays exempt ('0.0g Build All Configurations').
    """
    win_choices = set(builder_params["0.9 Trigger Type"]["choices"])
    linux_choices = set(builder_params["0.9-L Linux Trigger Type"]["choices"])
    mac_choices = set(builder_params["0.9-M macOS Trigger Type"]["choices"])

    for key, params in presets_module.PRESETS.items():
        if key in TRIGGER_LESS_PRESETS:
            # full_matrix deliberately carries NO '0.9 Trigger Type':
            # '0.0g Build All Configurations' compiles every trigger x
            # container variant and ignores the trigger selection.
            assert "0.9 Trigger Type" not in params, (
                f"{PRESETS}: preset {key!r} must NOT pin a '0.9 Trigger "
                "Type' (all-variants build ignores the trigger selection)"
            )
            assert params.get("0.0g Build All Configurations") is True, (
                f"{PRESETS}: preset {key!r} must set '0.0g Build All "
                "Configurations' True (it is the all-variants preset)"
            )
            continue

        if key in LINUX_PRESETS:
            assert "0.9-L Linux Trigger Type" in params, (
                f"{PRESETS}: linux preset {key!r} lacks a '0.9-L Linux "
                "Trigger Type' entry"
            )
            tt = params["0.9-L Linux Trigger Type"]
            assert tt in linux_choices, (
                f"{PRESETS}: linux preset {key!r} trigger type {tt!r} is "
                f"not a '0.9-L Linux Trigger Type' choice in {BUILDER}"
            )
            continue

        if key in MAC_PRESETS:
            assert "0.9-M macOS Trigger Type" in params, (
                f"{PRESETS}: mac preset {key!r} lacks a '0.9-M macOS "
                "Trigger Type' entry"
            )
            tt = params["0.9-M macOS Trigger Type"]
            assert tt in mac_choices, (
                f"{PRESETS}: mac preset {key!r} trigger type {tt!r} is "
                f"not a '0.9-M macOS Trigger Type' choice in {BUILDER}"
            )
            continue

        if key in MALDOC_FAMILY_PRESETS:
            # Document builders, not trigger artifacts: the ignition
            # source is MalDoc ('0.8 Output Extension Source': 'MalDoc').
            assert params.get("0.8 Output Extension Source") == "MalDoc", (
                f"{PRESETS}: maldoc-family preset {key!r} must pin "
                f"'0.8 Output Extension Source' == 'MalDoc' (document "
                f"builder), got {params.get('0.8 Output Extension Source')!r}"
            )
            continue

        # Bare Windows trigger preset (or a legacy composite built on one:
        # iso/html_smuggling/phishing_kit).
        assert "0.9 Trigger Type" in params, (
            f"{PRESETS}: preset {key!r} lacks a '0.9 Trigger Type' entry"
        )
        tt = params["0.9 Trigger Type"]
        assert tt in win_choices, (
            f"{PRESETS}: preset {key!r} trigger type {tt!r} is not a "
            f"'0.9 Trigger Type' choice in {BUILDER}"
        )


def test_every_preset_param_exists_in_builder(presets_module, builder_params):
    for key, params in presets_module.PRESETS.items():
        for pname in params:
            assert pname in builder_params, (
                f"{PRESETS}: preset {key!r} param {pname!r} has no "
                f'name="..." match in {BUILDER} (parameter renamed or typo?)'
            )


def test_every_preset_choice_value_is_a_builder_choice(
    presets_module, builder_params
):
    for key, params in presets_module.PRESETS.items():
        for pname, pval in params.items():
            choices = builder_params[pname]["choices"]
            if choices:
                assert pval in choices, (
                    f"{PRESETS}: preset {key!r} param {pname!r} value "
                    f"{pval!r} is not one of its {BUILDER} choices {choices}"
                )


def test_preset_bool_values_match_boolean_params(
    presets_module, builder_params
):
    for key, params in presets_module.PRESETS.items():
        for pname, pval in params.items():
            if isinstance(pval, bool):
                assert builder_params[pname]["ptype"] == "Boolean", (
                    f"{PRESETS}: preset {key!r} param {pname!r} supplies a "
                    f"bool but {BUILDER} declares parameter_type "
                    f"{builder_params[pname]['ptype']!r}"
                )


def test_decoy_file_inclusion_in_every_preset(presets_module, builder_params):
    p = "0.13 Decoy File Inclusion"
    blk = builder_params.get(p)
    assert blk is not None and blk["required"] is True, (
        f"{BUILDER}: {p!r} must exist and be the one required=True build "
        "parameter"
    )
    assert blk["ptype"] == "Boolean", (
        f"{BUILDER}: {p!r} must be Boolean, got {blk['ptype']!r}"
    )
    for key, params in presets_module.PRESETS.items():
        assert p in params, (
            f"{PRESETS}: preset {key!r} must set {p!r} (only required=True "
            "param; build fails without it)"
        )
        assert isinstance(params[p], bool), (
            f"{PRESETS}: preset {key!r} {p!r} must be a bool, got "
            f"{params[p]!r}"
        )


def test_no_file_upload_params_in_presets(presets_module, builder_params):
    for key, params in presets_module.PRESETS.items():
        for pname in params:
            assert builder_params[pname]["ptype"] != "File", (
                f"{PRESETS}: preset {key!r} includes upload param {pname!r}; "
                "presets must only cover params needing no operator file "
                "upload (override territory)"
            )


def test_preset_filenames_covers_every_preset(presets_module):
    assert set(presets_module.PRESET_FILENAMES) == set(presets_module.PRESETS), (
        f"{PRESETS}: PRESET_FILENAMES keys must equal PRESETS keys, got "
        f"{sorted(presets_module.PRESET_FILENAMES)}"
    )
    for key, fname in presets_module.PRESET_FILENAMES.items():
        assert isinstance(fname, str) and fname.strip(), (
            f"{PRESETS}: PRESET_FILENAMES[{key!r}] must be a non-empty string"
        )


def test_preset_notes_cover_all_presets_and_upload_exclusions(presets_module):
    notes = presets_module.PRESET_NOTES
    assert set(presets_module.PRESETS) <= set(notes), (
        f"{PRESETS}: PRESET_NOTES must cover every preset, missing "
        f"{sorted(set(presets_module.PRESETS) - set(notes))}"
    )
    assert "_uploads_excluded" in notes, (
        f"{PRESETS}: PRESET_NOTES must document the upload-excluded params "
        "under '_uploads_excluded'"
    )
    assert "0.9b Excel Source File" in notes["_uploads_excluded"], (
        f"{PRESETS}: the _uploads_excluded note must name the upload params "
        "(e.g. '0.9b Excel Source File')"
    )
    qr_note = notes.get("qr", "")
    assert "QR Code URL" in qr_note, (
        f"{PRESETS}: the qr note must call out the '0.9k QR Code URL' "
        "override requirement"
    )


def test_windows_loader_chain_in_every_preset(presets_module):
    """OS-aware loader chains (Phase 3): every preset pins its own OS's
    default loader chain. Bare Windows + maldoc-family + legacy composite
    presets keep the Windows shellcode-loader chain; linux_*/mac_* presets
    are split out into their own tests below. Phase 4 dropped the
    '0.0 Target OS' key: the OS is native (supported_os/selected_os), so
    only the chain params are asserted here."""
    chain = {
        "0.0 Main Payload Type": "Loader",
        "0.1 Loader Type": "Shellcode Loader",
        "0.2a Loader Architecture": "x64",
    }
    posix_keys = LINUX_PRESETS | MAC_PRESETS
    for key, params in presets_module.PRESETS.items():
        if key in posix_keys:
            continue
        for pname, pval in chain.items():
            assert params.get(pname) == pval, (
                f"{PRESETS}: preset {key!r} must keep the Windows shellcode "
                f"loader chain ({pname!r} == {pval!r}), got {params.get(pname)!r}"
            )


def test_linux_loader_chain_in_linux_presets(presets_module):
    # Phase 4: no '0.0 Target OS' key anymore (v4-native OS selection).
    chain = {
        "0.0 Main Payload Type": "Loader",
        "0.1-L Linux Loader Type": "ELF",
        "0.2a-L Linux Architecture": "x86_64",
        "0.3-L Linux Build Configuration": "release",
        "0.4-L Linux Injection Type": "2",
    }
    for key in LINUX_PRESETS:
        params = presets_module.PRESETS[key]
        for pname, pval in chain.items():
            assert params.get(pname) == pval, (
                f"{PRESETS}: linux preset {key!r} must pin the Linux loader "
                f"chain ({pname!r} == {pval!r}), got {params.get(pname)!r}"
            )


def test_macos_loader_chain_in_mac_presets(presets_module):
    # Phase 4: no '0.0 Target OS' key anymore (v4-native OS selection).
    chain = {
        "0.0 Main Payload Type": "Loader",
        "0.1-M macOS Loader Type": "MachO",
        "0.2a-M macOS Architecture": "x86_64",
        "0.3-M macOS Build Configuration": "release",
        "0.4-M macOS Injection Type": "1",
    }
    for key in MAC_PRESETS:
        params = presets_module.PRESETS[key]
        for pname, pval in chain.items():
            assert params.get(pname) == pval, (
                f"{PRESETS}: mac preset {key!r} must pin the macOS loader "
                f"chain ({pname!r} == {pval!r}), got {params.get(pname)!r}"
            )


# ---------------------------------------------------------------------------
# Phase 2 additions (PLAN.md PHASE 2): full_matrix + phishing_kit presets
# ---------------------------------------------------------------------------

PHISHING_KIT_GENERATE_PARAMS = {
    "7.0 Generate Redirector Configs": True,
    "8.0 Generate Decoy Document": True,
    "9.0 Generate Phishing Page": True,
}

PHISHING_KIT_CONFIG_PARAMS = [
    "7.1 Redirector Team Server URL",
    "7.2 Redirector Public Domain",
    "7.3 Redirector Decoy URL",
    "8.1 Decoy Template",
    "8.2 Decoy Company Name",
    "8.3 Decoy Recipient",
    "8.4 Decoy Format",
    "9.1 Phishing Template",
    "9.2 Phishing Org Name",
    "9.3 Phishing Domain",
    "9.4 Phishing Redirect URL",
    "9.5 GoPhish Webhook",
]


def test_phishing_kit_generate_booleans_and_trigger(presets_module):
    kit = presets_module.PRESETS.get("phishing_kit")
    assert isinstance(kit, dict), (
        f"{PRESETS}: the 'phishing_kit' preset must exist as a dict"
    )
    for pname, want in PHISHING_KIT_GENERATE_PARAMS.items():
        assert kit.get(pname) is want, (
            f"{PRESETS}: phishing_kit must set {pname!r} True (the kit "
            f"builds the full redirector/decoy/phishing-page set), got "
            f"{kit.get(pname)!r}"
        )
    assert kit.get("0.9 Trigger Type") == "HTML", (
        f"{PRESETS}: phishing_kit must pair the generators with the 'HTML' "
        f"smuggling trigger, got {kit.get('0.9 Trigger Type')!r}"
    )


def test_phishing_kit_carries_twelve_config_params(presets_module):
    kit = presets_module.PRESETS["phishing_kit"]
    for pname in PHISHING_KIT_CONFIG_PARAMS:
        assert pname in kit, (
            f"{PRESETS}: phishing_kit param {pname!r} missing; the 7.x/8.x/"
            "9.x generator config params ship at builder defaults"
        )


def test_new_preset_params_exist_verbatim_in_builder(presets_module, builder_params):
    for key in ("full_matrix", "phishing_kit"):
        params = presets_module.PRESETS[key]
        for pname in params:
            assert pname in builder_params, (
                f"{PRESETS}: preset {key!r} param {pname!r} has no "
                f'name="..." match in {BUILDER} (parameter renamed or typo?)'
            )


def test_new_preset_filesnames_and_notes(presets_module):
    filenames = presets_module.PRESET_FILENAMES
    notes = presets_module.PRESET_NOTES
    assert filenames.get("full_matrix") == "erebus_all_configs.zip", (
        f"{PRESETS}: PRESET_FILENAMES['full_matrix'] must be "
        f"'erebus_all_configs.zip', got {filenames.get('full_matrix')!r}"
    )
    assert filenames.get("phishing_kit") == "phishing_kit.zip", (
        f"{PRESETS}: PRESET_FILENAMES['phishing_kit'] must be "
        f"'phishing_kit.zip', got {filenames.get('phishing_kit')!r}"
    )
    for key in ("full_matrix", "phishing_kit"):
        assert key in notes and str(notes[key]).strip(), (
            f"{PRESETS}: PRESET_NOTES must carry a non-empty note for the "
            f"{key!r} preset"
        )


# ---------------------------------------------------------------------------
# Phase 3 additions (PLAN.md 'PHASE 3: full format matrix'): coverage
# assertions for the full preset matrix, container overlays, and the
# outer-transport alias table. builder.py stays the authority: every
# expected choice list is text-parsed from it, never hard-coded here.
# ---------------------------------------------------------------------------


def test_windows_trigger_presets_cover_all_builder_choices(
    presets_module, builder_params
):
    choices = set(builder_params["0.9 Trigger Type"]["choices"])
    covered = {
        presets_module.PRESETS[k]["0.9 Trigger Type"]
        for k in WINDOWS_TRIGGER_PRESETS | {"iso", "html_smuggling", "phishing_kit"}
    }
    assert covered == choices, (
        f"{PRESETS}: the Windows trigger presets must cover every "
        f"'0.9 Trigger Type' choice in {BUILDER}; missing "
        f"{sorted(choices - covered)}, extra {sorted(covered - choices)}"
    )


def test_linux_trigger_presets_cover_all_builder_choices(
    presets_module, builder_params
):
    choices = set(builder_params["0.9-L Linux Trigger Type"]["choices"])
    covered = {
        presets_module.PRESETS[k]["0.9-L Linux Trigger Type"]
        for k in LINUX_PRESETS
    }
    assert covered == choices, (
        f"{PRESETS}: the linux_* presets must cover every '0.9-L Linux "
        f"Trigger Type' choice in {BUILDER}; missing "
        f"{sorted(choices - covered)}, extra {sorted(covered - choices)}"
    )


def test_mac_trigger_presets_cover_all_builder_choices(
    presets_module, builder_params
):
    choices = set(builder_params["0.9-M macOS Trigger Type"]["choices"])
    covered = {
        presets_module.PRESETS[k]["0.9-M macOS Trigger Type"]
        for k in MAC_PRESETS
    }
    assert covered == choices, (
        f"{PRESETS}: the mac_* presets must cover every '0.9-M macOS "
        f"Trigger Type' choice in {BUILDER}; missing "
        f"{sorted(choices - covered)}, extra {sorted(covered - choices)}"
    )


def test_container_aliases_map_all_builder_container_choices(
    presets_module, builder_params
):
    choices = set(builder_params["3.0 Container Type"]["choices"])
    overlays = presets_module.CONTAINERS
    mapped = {overlay["3.0 Container Type"] for overlay in overlays.values()}
    assert mapped == choices, (
        f"{PRESETS}: CONTAINERS aliases must map onto all "
        f"'3.0 Container Type' choices in {BUILDER} exactly; missing "
        f"{sorted(choices - mapped)}, extra {sorted(mapped - choices)}"
    )
    # one alias per choice, no alias shadows another choice
    assert len(overlays) == len(mapped), (
        f"{PRESETS}: CONTAINERS must carry one alias per container choice "
        f"({len(mapped)} choices), got {len(overlays)} aliases"
    )
    # every overlay pins its own '3.0 Container Type'
    for alias, overlay in overlays.items():
        assert isinstance(overlay, dict) and "3.0 Container Type" in overlay, (
            f"{PRESETS}: CONTAINERS[{alias!r}] must be a dict pinning a "
            "'3.0 Container Type' entry"
        )


def test_outer_transport_aliases_map_non_none_builder_choices(
    presets_module, builder_params
):
    choices = set(builder_params["3.0T Outer Transport"]["choices"]) - {"None"}
    transports = presets_module.OUTER_TRANSPORT
    mapped = set(transports.values())
    assert mapped == choices, (
        f"{PRESETS}: OUTER_TRANSPORT aliases must map onto the non-None "
        f"'3.0T Outer Transport' choices in {BUILDER} exactly; missing "
        f"{sorted(choices - mapped)}, extra {sorted(mapped - choices)}"
    )
    # one alias per non-None choice; no 'none' key (omitting the
    # outer_transport entry key means the builder default 'None')
    assert len(transports) == len(mapped), (
        f"{PRESETS}: OUTER_TRANSPORT must carry one alias per non-None "
        f"transport choice ({len(mapped)} choices), got {len(transports)}"
    )
    assert "none" not in transports, (
        f"{PRESETS}: OUTER_TRANSPORT must NOT carry a 'none' key (omit the "
        "entry key instead; the builder default is already 'None')"
    )


def test_maldoc_family_covers_all_builder_output_formats(
    presets_module, builder_params
):
    choices = set(builder_params["0.9p MalDoc Output Format"]["choices"])
    mode_choices = set(builder_params["0.9 Create MalDoc"]["choices"])
    format_keys = MALDOC_FAMILY_PRESETS - {"vba_module", "maldoc_matrix"}
    covered = {
        presets_module.PRESETS[k]["0.9p MalDoc Output Format"]
        for k in format_keys
    }
    assert covered == choices, (
        f"{PRESETS}: the maldoc format presets must cover every '0.9p "
        f"MalDoc Output Format' choice in {BUILDER}; missing "
        f"{sorted(choices - covered)}, extra {sorted(covered - choices)}"
    )
    # vba_module / maldoc_matrix vary through '0.9 Create MalDoc' modes
    # instead of an output format.
    assert presets_module.PRESETS["vba_module"]["0.9 Create MalDoc"] == (
        "VBA Module Only"
    ), (
        f"{PRESETS}: vba_module must pin '0.9 Create MalDoc' == "
        "'VBA Module Only'"
    )
    assert presets_module.PRESETS["maldoc_matrix"]["0.9 Create MalDoc"] == (
        "Build Matrix"
    ), (
        f"{PRESETS}: maldoc_matrix must pin '0.9 Create MalDoc' == "
        "'Build Matrix'"
    )
    # and both mode values are real builder choices
    for key in ("vba_module", "maldoc_matrix"):
        mode = presets_module.PRESETS[key]["0.9 Create MalDoc"]
        assert mode in mode_choices, (
            f"{PRESETS}: preset {key!r} '0.9 Create MalDoc' value {mode!r} "
            f"is not a choice in {BUILDER}"
        )


def test_html_smuggling_is_an_exact_alias_of_html(presets_module):
    assert presets_module.PRESETS["html_smuggling"] == (
        presets_module.PRESETS["html"]
    ), (
        f"{PRESETS}: 'html_smuggling' must stay an exact back-compat alias "
        "of the 'html' preset (same dict content)"
    )


def test_container_overlay_params_exist_verbatim_in_builder(
    presets_module, builder_params
):
    for alias, overlay in presets_module.CONTAINERS.items():
        for pname in overlay:
            assert pname in builder_params, (
                f"{PRESETS}: CONTAINERS[{alias!r}] param {pname!r} has no "
                f'name="..." match in {BUILDER} (parameter renamed or typo?)'
            )


def test_container_overlay_choice_values_are_builder_choices(
    presets_module, builder_params
):
    for alias, overlay in presets_module.CONTAINERS.items():
        for pname, pval in overlay.items():
            choices = builder_params[pname]["choices"]
            if choices:
                assert pval in choices, (
                    f"{PRESETS}: CONTAINERS[{alias!r}] param {pname!r} "
                    f"value {pval!r} is not one of its {BUILDER} choices "
                    f"{choices}"
                )


def test_container_overlay_bool_values_match_boolean_params(
    presets_module, builder_params
):
    for alias, overlay in presets_module.CONTAINERS.items():
        for pname, pval in overlay.items():
            if isinstance(pval, bool):
                assert builder_params[pname]["ptype"] == "Boolean", (
                    f"{PRESETS}: CONTAINERS[{alias!r}] param {pname!r} "
                    f"supplies a bool but {BUILDER} declares parameter_type "
                    f"{builder_params[pname]['ptype']!r}"
                )


def test_no_file_upload_params_in_container_overlays(
    presets_module, builder_params
):
    for alias, overlay in presets_module.CONTAINERS.items():
        for pname in overlay:
            assert builder_params[pname]["ptype"] != "File", (
                f"{PRESETS}: CONTAINERS[{alias!r}] includes upload param "
                f"{pname!r}; container overlays must only cover params "
                "needing no operator file upload (override territory)"
            )


def test_outer_transport_values_are_builder_choices(
    presets_module, builder_params
):
    choices = set(builder_params["3.0T Outer Transport"]["choices"])
    for alias, value in presets_module.OUTER_TRANSPORT.items():
        assert value in choices, (
            f"{PRESETS}: OUTER_TRANSPORT[{alias!r}] value {value!r} is not "
            f"a '3.0T Outer Transport' choice in {BUILDER}"
        )