"""Targeted regression tests for SR-PyOpt-A sanitizer optimizations and /. path boundaries."""

from __future__ import annotations

import gc
import re
from dataclasses import replace
from pathlib import Path, PurePosixPath

import pytest

from snapshot_runner import security


def _synth_token(prefix: str, tail: str) -> str:
    return prefix + tail


@pytest.mark.parametrize(
    "raw_path",
    [
        "",
        "/",
        "//",
        "///",
        ".",
        "./",
        "/.",
        "//.",
        "..",
        "../",
        "/..",
        "a",
        "a/",
        "a///",
        "a/.",
        "a/./",
        "a/./.",
        "a/././",
        "a/b/.",
        "a/./b/.",
        "a/..",
        "a/../.",
        "//a/.",
        "a/config.yaml/.",
        "a/config.yaml/./.",
        "a/data.csv/.",
        "a/.env/.",
        "a/.gitattributes/.",
        "a/module.py/.",
        "a/module.py/",
        "a/foo.bar.",
        "...",
    ],
)
def test_fast_basename_matches_pure_posix_path_oracle(raw_path: str) -> None:
    expected = PurePosixPath(raw_path.rstrip("/")).name
    assert security._fast_basename_from_raw(raw_path) == expected
    assert security._fast_basename_from_raw(raw_path) == PurePosixPath(raw_path).name


@pytest.mark.parametrize(
    ("raw_path", "expected_basename"),
    [
        ("/tmp/dir/.", "dir"),
        ("/tmp/dir/./.", "dir"),
        ("/tmp/.env/.", "path"),
        ("/tmp/secrets.yaml/.", "path"),
        ("/tmp/server.pem/.", "path"),
        ("/.", "path"),
        ("//.", "path"),
        ("/tmp/..", ".."),
        ("/tmp/a/../.", ".."),
        ("/tmp/file.py///", "file.py"),
    ],
)
def test_safe_basename_handles_trailing_dot_and_slash_boundaries(
    raw_path: str, expected_basename: str
) -> None:
    assert security._safe_basename(raw_path) == expected_basename


@pytest.mark.parametrize(
    "era_rules_obj",
    [
        security.SCAN_RULES_V2,
        security.SCAN_RULES_EPOCH_5,
        security.SCAN_RULES_EPOCH_6,
        security.SCAN_RULES_EPOCH_7,
        security.CURRENT_RULES,
    ],
    ids=("era4", "era5", "era6", "era7", "current"),
)
def test_path_classifiers_preserve_dot_boundary_parity_across_all_eras(
    era_rules_obj: security.SanitizerRules,
) -> None:
    samples = [
        "a/config.yaml/.",
        "a/config.yaml/./.",
        "a/config.yml/.",
        "a/module.py/.",
        "a/data.csv/.",
        "a/.env/.",
        "a/.gitattributes/.",
        "a/secrets.yaml/.",
        "a/../b.py",
        "a/./b.py",
        "a//b.py",
        "/a/b.py",
        ".",
        "..",
        "/",
        "//",
        "src/app.py",
        "config/app.yaml",
        "config/secrets.yaml",
    ]
    with security.era_rules(era_rules_obj):
        for rel in samples:
            p = PurePosixPath(rel)
            expected_yaml = (
                security._component_suffix(p.name).lower() in era_rules_obj.yaml_text_suffixes
            )
            assert security.is_yaml_content_path(rel) is expected_yaml, rel

            expected_sensitive = (
                p.is_absolute()
                or ".." in p.parts
                or any(security._is_sensitive_path_component(part) for part in p.parts)
            )
            assert security.is_sensitive_repository_path(rel) is expected_sensitive, rel

            expected_relevant = (not expected_sensitive) and (
                security._component_suffix(p.name).lower() in era_rules_obj.allowed_text_suffixes
                or p.name.lower() in era_rules_obj.allowed_extensionless_names
                or p.name == era_rules_obj.attributes_file_name
            )
            assert security.is_relevant_text_path(rel) is expected_relevant, rel

            expected_bounded = (
                p.name == era_rules_obj.attributes_file_name
                or security._component_suffix(p.name).lower()
                in era_rules_obj.bounded_diff_text_suffixes
            )
            assert security._is_explicit_bounded_diff_text_path(rel) is expected_bounded, rel

            # classify_scan_mode error precedence: YAML refusal happens before canonical path check
            if expected_yaml:
                with pytest.raises(security.SecurityError) as exc_info:
                    security.classify_scan_mode(rel)
                assert str(exc_info.value) == security.YAML_CONTENT_REFUSED
            elif p.is_absolute() or ".." in p.parts or p.as_posix() != rel:
                with pytest.raises(security.SecurityError, match="canonical relative path"):
                    security.classify_scan_mode(rel)
            elif not expected_relevant:
                with pytest.raises(security.SecurityError, match="approved text path"):
                    security.classify_scan_mode(rel)
            else:
                assert security.classify_scan_mode(rel) is security.ScanMode.PLAIN_TEXT


@pytest.mark.parametrize(
    "era_rules_obj",
    [
        security.SCAN_RULES_V2,
        security.SCAN_RULES_EPOCH_5,
        security.SCAN_RULES_EPOCH_6,
        security.SCAN_RULES_EPOCH_7,
        security.CURRENT_RULES,
    ],
    ids=("era4", "era5", "era6", "era7", "current"),
)
def test_known_era_rules_activate_all_literal_guards(
    era_rules_obj: security.SanitizerRules,
) -> None:
    fast = security._fast_rules(era_rules_obj)
    assert fast.pem_literal_guard == "-----"
    assert fast.auth_ascii_guard == "authorization"
    assert fast.bearer_ascii_guard == "bearer"
    assert fast.file_uri_guard == "://"
    for category, _pattern, _marker, guards in fast.pattern_entries:
        assert guards is not None and len(guards) > 0, category


def test_custom_and_flagged_patterns_bypass_literal_guards_safely() -> None:
    # 1. Custom token pattern without known literal guard must still redact
    custom_rules = replace(
        security.CURRENT_RULES,
        token_patterns=(
            *security.CURRENT_RULES.token_patterns,
            ("CUSTOM_SECRET", re.compile(r"\bMYCUSTOM_[0-9]{8}\b")),
            # Same known pattern string but with IGNORECASE must NOT use case-sensitive literal guard
            ("OPENAI_ICASE", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b", re.IGNORECASE)),
        ),
        # Custom auth/bearer/pem/file_uri patterns without standard anchor strings
        auth_header_re=re.compile(r"(?P<prefix>X-Custom-Auth:\s*)(?P<value>\S+)"),
        bearer_re=re.compile(r"TokenAuth\s+[A-Za-z0-9]{10,}"),
        pem_boundary_re=re.compile(r"===\s*(?P<kind>BEGIN|END)\s+(?P<label>SECRET)\s*==="),
        file_uri_re=re.compile(r"localfile:/[A-Za-z0-9_/.-]+"),
    )
    fast = security._fast_rules(custom_rules)
    assert fast.pem_literal_guard is None
    assert fast.auth_ascii_guard is None
    assert fast.bearer_ascii_guard is None
    assert fast.file_uri_guard is None
    assert fast.pattern_entries[-2][3] is None
    assert fast.pattern_entries[-1][3] is None

    with security.era_rules(custom_rules):
        sample = (
            "MYCUSTOM_12345678 "
            + _synth_token("SK-", "AbCdEfGhIjKlMnOpQr")
            + " X-Custom-Auth: rawsecret TokenAuth abcdef123456 localfile:/etc/hosts"
        )
        res = security.sanitize_text(sample, scan_mode=security.ScanMode.PLAIN_TEXT)
        assert "[REDACTED_CUSTOM_SECRET]" in res.text
        assert "[REDACTED_OPENAI_ICASE]" in res.text
        assert "[REDACTED_AUTH]" in res.text
        assert "[REDACTED_BEARER]" in res.text
        assert "[REDACTED_FILE_URI]" in res.text

        custom_pem = "=== BEGIN SECRET ===\npayload\n=== END SECRET ===\n"
        with pytest.raises(security.SecurityError, match="PEM credential boundary"):
            security.sanitize_text(custom_pem, scan_mode=security.ScanMode.PLAIN_TEXT)
        assert security._has_unclosed_secret_boundary("=== BEGIN SECRET ===\npayload\n") is True


def test_non_ascii_unicode_case_folding_is_not_skipped_by_ascii_guards() -> None:
    # CPython re.IGNORECASE folds U+0131 (dotless i), U+0130 (dotted I), U+017F (long s), U+212A (Kelvin K)
    auth_dotless_i = "Author\u0131zation: Basic dXNlcjpwYXNz"
    res_auth = security.sanitize_text(auth_dotless_i, scan_mode=security.ScanMode.PLAIN_TEXT)
    assert res_auth.redactions == {"AUTH": 1}
    assert "[REDACTED_AUTH]" in res_auth.text

    # Non-ASCII prefix alongside ASCII Bearer/Authorization
    cjk_bearer = "中文 " + _synth_token("Bea", "rer AbCdEf1234")
    res_bearer = security.sanitize_text(cjk_bearer, scan_mode=security.ScanMode.PLAIN_TEXT)
    assert res_bearer.redactions == {"BEARER": 1}
    assert "[REDACTED_BEARER]" in res_bearer.text

    # Non-ASCII dotless i + Kelvin K in PEM private key header
    pem_dotless_i = (
        "-----BE" + "GIN PR\u0131VATE KEY-----\nSECRET_LINE\n-----E" + "ND PRIVATE KEY-----\n"
    )
    with pytest.raises(security.SecurityError, match="PEM credential boundary"):
        security.sanitize_text(pem_dotless_i, scan_mode=security.ScanMode.PLAIN_TEXT)
    pem_kelvin_matched = (
        "-----BE"
        + "GIN PR\u0131VATE \u212aEY-----\nSECRET_LINE\n-----E"
        + "ND PRIVATE \u212aEY-----\n"
    )
    with pytest.raises(security.SecurityError, match="PEM credential boundary"):
        security.sanitize_text(pem_kelvin_matched, scan_mode=security.ScanMode.PLAIN_TEXT)
    assert security._has_unclosed_secret_boundary("-----BE" + "GIN PR\u0131VATE \u212aEY-----\nX")

    # Non-ASCII long s (U+017F) in Authorization scheme (Basic / SSWS) and file URI with dotless i
    auth_long_s = "Author\u0131zation: Ba\u017fic dXNlcjpwYXNz"
    res_long_s = security.sanitize_text(auth_long_s, scan_mode=security.ScanMode.PLAIN_TEXT)
    assert res_long_s.redactions == {"AUTH": 1}

    uri_dotless_i = "f\u0131le:///opt/secret/data.txt"
    res_uri = security.sanitize_text(uri_dotless_i, scan_mode=security.ScanMode.PLAIN_TEXT)
    assert res_uri.redactions == {"FILE_URI": 1}

    # Control line check also enforces non-ASCII case folding
    with pytest.raises(security.SecurityError, match="control line contains credential"):
        security._validate_diff_control_line("index " + auth_dotless_i)


def test_fast_rules_cache_evicts_temporary_sanitizer_rules_on_gc() -> None:
    gc.collect()
    baseline_size = len(security._FAST_RULES_CACHE)

    temp_ids: list[int] = []
    for idx in range(200):
        custom = replace(
            security.CURRENT_RULES,
            redaction_marker=f"[CUSTOM_{idx}_{{category}}]",
        )
        temp_ids.append(id(custom))
        with security.era_rules(custom):
            out = security.sanitize_text(
                _synth_token("AK", "IA") + "0123456789ABCDEF",
                scan_mode=security.ScanMode.PLAIN_TEXT,
            )
            assert out.text == f"[CUSTOM_{idx}_AWS_ACCESS_KEY]"
        del custom

    gc.collect()
    assert len(security._FAST_RULES_CACHE) <= baseline_size + 1
    # Verify none of the reclaimed temporary rule IDs are pinned as live entries
    for tid in temp_ids:
        entry = security._FAST_RULES_CACHE.get(tid)
        assert entry is None or entry[0]() is not None


def test_residual_credential_splice_after_path_relativization_fails_closed() -> None:
    # Input has no token before path redaction, but basename sanitization replaces '!' with '_',
    # producing an OPENAI_TOKEN pattern inside <ABS_PATH:...>, which must fail closed.
    spliced = "see /var/secret/" + _synth_token("sk-", "0123456789!abcd!ef") + "\n"
    with pytest.raises(security.SecurityError, match="residual credential pattern"):
        security.sanitize_text(
            spliced,
            scan_mode=security.ScanMode.PLAIN_TEXT,
        )

    # Same fail-closed check via explicit_paths replacement
    explicit = Path("/var/secret/" + _synth_token("sk-", "0123456789 abcd ef"))
    with pytest.raises(security.SecurityError, match="residual credential pattern"):
        security.sanitize_text(
            f"see {explicit}\n",
            scan_mode=security.ScanMode.PLAIN_TEXT,
            explicit_paths=(explicit,),
        )


def test_validate_diff_control_line_preserves_pem_and_credential_error_messages() -> None:
    pem = (
        "-----BE" + "GIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----E" + "ND RSA PRIVATE KEY-----"
    )
    with pytest.raises(security.SecurityError, match="PEM credential boundary cannot be proven"):
        security._validate_diff_control_line(pem)

    with pytest.raises(
        security.SecurityError, match="unified diff control line contains credential"
    ):
        security._validate_diff_control_line(
            "index " + _synth_token("AK", "IA") + "0123456789ABCDEF"
        )

    # Already redacted Authorization header in control line stays accepted (matches baseline)
    security._validate_diff_control_line("index Author" + "ization: [REDACTED_AUTH]")


def test_era_4_5_6_7_equivalence_for_tokens_auth_and_paths() -> None:
    sample = "\n".join(
        [
            "gh_pat=" + _synth_token("github_", "pat_") + "AbCdEfGhIjKlMnOpQrStUvWx",
            "slack=" + _synth_token("xo", "xb-") + "1234567890-abcdefghij",
            "html=<div>hello</div>",
            "auth_false=Author" + "ization: false",
            "dot_path=/tmp/dir/.",
        ]
    )
    with security.era_rules(security.SCAN_RULES_V2):
        e4 = security.sanitize_text(sample, scan_mode=security.ScanMode.PLAIN_TEXT)
    with security.era_rules(security.SCAN_RULES_EPOCH_5):
        e5 = security.sanitize_text(sample, scan_mode=security.ScanMode.PLAIN_TEXT)
    with security.era_rules(security.SCAN_RULES_EPOCH_6):
        e6 = security.sanitize_text(sample, scan_mode=security.ScanMode.PLAIN_TEXT)
    with security.era_rules(security.SCAN_RULES_EPOCH_7):
        e7 = security.sanitize_text(sample, scan_mode=security.ScanMode.PLAIN_TEXT)

    # Era 4 and Era 5 share identical token/auth/path rules (only allowed_text_suffixes differ)
    assert e4 == e5
    assert "GITHUB_TOKEN" not in e4.redactions
    assert "SLACK_TOKEN" not in e4.redactions
    assert e4.redactions["AUTH"] == 1  # Era 4/5 redacts unquoted `false`
    assert "<ABS_PATH:dir:" in e4.text

    # Era 6 and Era 7 harden tokens, HTML closing tags, and auth false positives
    assert e6 == e7
    assert e6.redactions["GITHUB_TOKEN"] == 1
    assert e6.redactions["SLACK_TOKEN"] == 1
    assert "AUTH" not in e6.redactions
    assert "<div>hello</div>" in e6.text
    assert "<ABS_PATH:dir:" in e6.text
