"""T1 builder-seam checks (Phase 2 WS-A): the two new loader-source build
parameters in erebus_wrapper/erebus/builder.py and the provided-loader
branch in build().

Text-parses builder.py (CRLF; names/choices are quoted literals that never
span lines) via the conftest parser. builder.py is the authority: if the
seam moves, these tests fail and the eventing pipeline must follow.
"""

import re

BUILDER = "Payload_Type/erebus/erebus_wrapper/erebus/builder.py"


def _src(builder_source) -> str:
    return builder_source


def _provided_loader_section(src: str) -> str:
    """Slice the 'Provided Loader Section' block out of build()."""
    start = src.find("Provided Loader Section")
    assert start != -1, (
        f"{BUILDER}: no 'Provided Loader Section' marker; the Phase 2 "
        "provided-loader branch in build() is missing"
    )
    end = src.find("End of Provided Loader Section", start)
    assert end != -1, (
        f"{BUILDER}: no 'End of Provided Loader Section' marker; the "
        "provided-loader block is unterminated"
    )
    return src[start:end]


def test_loader_source_param_is_chooseone_with_both_choices(builder_params, builder_source):
    src = _src(builder_source)
    blk = builder_params.get("0.1b Loader Source")
    assert blk is not None, (
        f"{BUILDER}: the '0.1b Loader Source' BuildParameter is missing"
    )
    assert blk["ptype"] == "ChooseOne", (
        f"{BUILDER}: '0.1b Loader Source' must be ChooseOne, got "
        f"{blk['ptype']!r}"
    )
    assert blk["choices"] == ["Erebus Loader", "Provided Loader"], (
        f"{BUILDER}: '0.1b Loader Source' choices must be "
        f"['Erebus Loader', 'Provided Loader'], got {blk['choices']!r}"
    )
    m = re.search(
        r'name\s*=\s*"0\.1b Loader Source".*?default_value\s*=\s*"Erebus Loader"',
        src,
        re.S,
    )
    assert m, (
        f"{BUILDER}: '0.1b Loader Source' must default to 'Erebus Loader' "
        "(backward compatible with every v1 preset)"
    )


def test_provided_loader_file_param_is_file_type(builder_params):
    blk = builder_params.get("0.1c Provided Loader File")
    assert blk is not None, (
        f"{BUILDER}: the '0.1c Provided Loader File' BuildParameter is missing"
    )
    assert blk["ptype"] == "File", (
        f"{BUILDER}: '0.1c Provided Loader File' must be "
        f"BuildParameterType.File, got {blk['ptype']!r}"
    )
    assert blk["required"] is False, (
        f"{BUILDER}: '0.1c Provided Loader File' must be optional "
        "(required=False); the default Erebus Loader path needs no file"
    )


def test_provided_loader_guard_variable_in_build(builder_source):
    src = _src(builder_source)
    # the guard variable is assigned from the build parameters and only
    # engages on the Windows Shellcode Loader chain with source=Provided
    assert re.search(r"provided_loader\s*=\s*\(", src), (
        f"{BUILDER}: no 'provided_loader = (' guard assignment in build()"
    )
    assert re.search(
        r'get_parameter\(\s*"0\.1b Loader Source"\s*\)\s*==\s*"Provided Loader"',
        src,
    ), (
        f"{BUILDER}: the provided_loader guard must compare "
        "'0.1b Loader Source' == 'Provided Loader'"
    )


def test_provided_loader_skips_shellcrypt_and_compile(builder_source):
    src = _src(builder_source)
    # every obfuscation / compile skip must be gated on 'not provided_loader'
    # so the default Erebus Loader path is unchanged
    skips = re.findall(r"not\s+provided_loader", src)
    assert len(skips) >= 3, (
        f"{BUILDER}: expected the shellcrypt obfuscation block and the "
        "Erebus.Loaders compile (at least 3 sites) to be skipped via "
        f"'not provided_loader', found {len(skips)}"
    )


def test_provided_loader_mz_magic_check(builder_source):
    section = _provided_loader_section(_src(builder_source))
    # MZ magic: the staged bytes must start with the PE signature
    assert "\\x4d\\x5a" in section, (
        f"{BUILDER}: the provided-loader branch must verify the MZ magic "
        "(\\x4d\\x5a) before staging the binary"
    )
    assert re.search(r"not a PE|MZ ", section), (
        f"{BUILDER}: the MZ rejection must carry a clear build error saying "
        "the provided loader is not a PE"
    )
    # the check must reject BEFORE the bytes are staged
    magic = section.find("\\x4d\\x5a")
    write = re.search(r"_pl_dest\.write_bytes", section)
    assert write and magic < write.start(), (
        f"{BUILDER}: the MZ magic check must run before the loader bytes "
        "are written to payload/"
    )


def test_provided_loader_uses_rpc_file_get_content(builder_source):
    src = _src(builder_source)
    section = _provided_loader_section(src)
    assert "SendMythicRPCFileGetContent" in section, (
        f"{BUILDER}: the provided-loader branch must fetch the uploaded file "
        "via SendMythicRPCFileGetContent (same pattern as the other File "
        "params)"
    )
    assert re.search(
        r'get_parameter\(\s*"0\.1c Provided Loader File"\s*\)', section
    ), (
        f"{BUILDER}: the file id must come from the '0.1c Provided Loader "
        "File' parameter"
    )
    # staged straight to payload/erebus.<0.2 Loader Format>
    assert re.search(r'erebus\.\{_pl_format\}', section), (
        f"{BUILDER}: the provided loader must be staged to "
        "payload/erebus.<0.2 Loader Format> so everything downstream "
        "consumes payload/ unchanged"
    )


def test_wrapper_payload_requirements_unchanged(builder_source):
    src = _src(builder_source)
    count = len(re.findall(r"WrapperPayloadRequirement\(", src))
    assert count == 14, (
        f"{BUILDER}: wrapper_payload_requirements must stay at the 14 v1 "
        f"entries (the seam adds no requirements), parsed {count}"
    )