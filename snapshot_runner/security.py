"""Deterministic secret and path handling for repository snapshot artifacts."""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import math
import os
import re
import stat
import weakref
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path, PurePosixPath
from types import MappingProxyType


class SecurityError(RuntimeError):
    """Raised when unsafe text cannot be bounded or redacted reliably."""


class RunnerError(RuntimeError):
    """A coded Runner failure with a short message safe for public output."""

    def __init__(self, code: str, message: str) -> None:
        if (
            re.fullmatch(r"[A-Z][A-Z0-9_]{2,63}", code) is None
            or not message
            or len(message.encode("utf-8")) > 512
            or "\n" in message
            or "\r" in message
        ):
            raise ValueError("invalid public Runner error")
        self.code = code
        self.message = message
        super().__init__(message)


#: The only state-home subdirectory the Runner writes.
RUNNER_STATE_DIRECTORY = "snapshot-runner"
REPOSITORY_VALIDATION_FAILED = "REPOSITORY_VALIDATION_FAILED"
ARTIFACT_VALIDATION_FAILED = "ARTIFACT_VALIDATION_FAILED"
ARTIFACT_PUBLISH_FAILED = "ARTIFACT_PUBLISH_FAILED"
ARTIFACT_NOT_FOUND = "ARTIFACT_NOT_FOUND"
GIT_PREFLIGHT_FAILED = "GIT_PREFLIGHT_FAILED"
SNAPSHOT_COLLECTION_FAILED = "SNAPSHOT_COLLECTION_FAILED"
GIT_COMMAND_FAILED = "GIT_COMMAND_FAILED"

MAX_SANITIZE_DEPTH = 32
MAX_SANITIZE_ELEMENTS = 10_000
MAX_DIFF_PATH_CANDIDATES = 128
MAX_EXTENSIONLESS_TEXT_BYTES = 64 * 1024
SCAN_CLASSIFIER_VERSION = 2
# Every classifier version a supported artifact era may declare. A manifest naming a version
# outside this set is still refused, so widening it only ever admits a registered artifact era.
SUPPORTED_SCAN_CLASSIFIER_VERSIONS = frozenset({SCAN_CLASSIFIER_VERSION})
YAML_CONTENT_REFUSED = "yaml_content_refused"

PEM_PRIVATE_KEY_BOUNDARY_RE = re.compile(
    r"-{5}(?P<kind>BEGIN|END)[ \t]+"
    r"(?P<label>PRIVATE[ \t]+KEY|ENCRYPTED[ \t]+PRIVATE[ \t]+KEY|"
    r"RSA[ \t]+PRIVATE[ \t]+KEY|DSA[ \t]+PRIVATE[ \t]+KEY|"
    r"EC[ \t]+PRIVATE[ \t]+KEY|OPENSSH[ \t]+PRIVATE[ \t]+KEY)[ \t]*-{5}",
    re.IGNORECASE,
)
FILE_URI_RE = re.compile(r"(?i)\bfile://(?:localhost)?/(?:[^\s\x00\"'<>\\]|\\(?![\"']))+")
AUTH_HEADER_RE = re.compile(
    r"(?i)(?P<prefix>\b(?:proxy-)?authorization(?:\\?[\"'])?\s*[:=]\s*(?P<openq>\\\"|\\'|[\"'])?)"
    r"(?P<value>"
    r"(?(openq)"
    r"(?:\[REDACTED(?:_[A-Z0-9_]+)?\]|(?:Bearer|Basic|Digest|Token|Api-?Key|OAuth|Negotiate|HOBA|Mutual|Bot|SSWS|AWS4-HMAC-SHA256)[ \t]+(?:[^\r\n\"'\\]|\\(?![\"']))+|(?!(?:true|false|null|none|undefined|required|optional|readonly|string|str|int|bool|float|bytes|any|object|dict|list)\b)[A-Za-z0-9._~+/=-]{6,})"
    r"|"
    r"(?:\[REDACTED(?:_[A-Z0-9_]+)?\]|(?:Bearer|Basic|Digest|Token|Api-?Key|OAuth|Negotiate|HOBA|Mutual|Bot|SSWS|AWS4-HMAC-SHA256)[ \t]+(?:[^\r\n\"'\\]|\\(?![\"']))+|(?!(?:true|false|null|undefined)\b)(?:(?=.*[0-9+/=-])[A-Za-z0-9._~+/=-]{8,}|[A-Za-z0-9+/=-]{16,})(?=$|[\r\n\s,;}\])\"'\\]))"
    r"))"
    r"(?(openq)(?=(?P=openq)))"
)
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
# A match may consume a backslash only when it is not the escape of a following
# quote: swallowing the backslash of \" would downgrade the escaped quote to a
# bare one and corrupt the surrounding JSON or quoted region of captured text.
# Paths therefore end at an escape sequence exactly as they end at a quote,
# while interior backslashes stay fully redacted.
ABSOLUTE_PATH_RE = re.compile(
    r"(?<![\w+.:/~<-])/(?!/)"
    r"(?:(?:[^\s\x00\"'<>|\\]|\\(?![\"']))+/)*"
    r"(?:[^\s\x00\"'<>|,;:)\\]|\\(?![\"']))*"
)

KNOWN_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OPENAI_TOKEN", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b")),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[A-Za-z0-9_-]{20,}\b")),
    (
        "SLACK_TOKEN",
        re.compile(r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]+-[A-Za-z0-9-]{10,})\b"),
    ),
    (
        "STRIPE_TOKEN",
        re.compile(r"\b(?:sk_live|sk_test|rk_live|rk_test|whsec)_[A-Za-z0-9]{16,}\b"),
    ),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}\b")),
    (
        "CLOUD_CREDENTIAL",
        re.compile(
            r"\b(?:glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|"
            r"ya29\.[A-Za-z0-9_-]{16,}(?:\.[A-Za-z0-9_-]+)*|do[por]_v1_[a-f0-9]{32,}|"
            r"hf_[A-Za-z0-9]{20,}|hvs\.[A-Za-z0-9_-]{20,}|"
            r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|dapi[a-f0-9]{24,}|"
            r"LTAI[A-Za-z0-9]{12,})\b"
        ),
    ),
)

SENSITIVE_FILE_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx"})
SENSITIVE_EXACT_FILE_NAMES = frozenset(
    {
        ".env",
        ".netrc",
        "id_rsa",
        "id_ed25519",
        "credentials",
        "secrets",
    }
)
SENSITIVE_YAML_NAME_RE = re.compile(
    r"^(?:\.?|.*\.)(?:secrets?|credentials?|vault)(?:\.[^.]+)*\.ya?ml$"
)
ALLOWED_TEXT_SUFFIXES = frozenset(
    {
        ".py",
        ".pyi",
        ".md",
        ".rst",
        ".txt",
        ".toml",
        ".json",
        ".jsonc",
        ".jsonl",
        ".yaml",
        ".yml",
        ".sh",
        ".bash",
        ".zsh",
        ".fish",
        ".ps1",
        ".psd1",
        ".psm1",
        ".sql",
        ".ini",
        ".cfg",
        ".conf",
        ".service",
        ".timer",
        ".policy",
        ".nft",
        ".in",
        ".xml",
        ".svg",
        ".html",
        ".css",
        ".scss",
        ".less",
        ".astro",
        ".vue",
        ".svelte",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".mts",
        ".cts",
        ".tsx",
        ".jsx",
        ".lock",
        ".mod",
        ".sum",
        ".mako",
        ".lark",
        ".patch",
        ".proto",
        ".cmake",
        ".mk",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".cxx",
        ".hpp",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".kts",
        ".swift",
        ".rb",
        ".cs",
    }
)
ALLOWED_EXTENSIONLESS_NAMES = frozenset(
    {
        "justfile",
        "makefile",
        "dockerfile",
        ".gitignore",
        ".python-version",
        ".editorconfig",
        ".gitkeep",
    }
)
YAML_TEXT_SUFFIXES: frozenset[str] = frozenset()
RASTER_IMAGE_MEDIA_TYPES = {
    ".jpeg": "image/jpeg",
    ".jpg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
}
RASTER_IMAGE_EVIDENCE_RE = re.compile(
    r"binary image evidence\n"
    r"media_type: (?P<media_type>image/(?:jpeg|png|webp))\n"
    r"byte_size: (?P<byte_size>0|[1-9][0-9]*)\n"
    r"sha256: (?P<sha256>[0-9a-f]{64})\n"
)
REPOSITORY_NAME_RE = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._-]{0,127}")


@dataclass(frozen=True, slots=True, weakref_slot=True)
class SanitizerRules:
    """One release's sanitization rule data, kept so an era stays re-readable.

    A read re-redacts, re-classifies and re-serializes a stored body and refuses the artifact
    unless the result reproduces its own bytes, so every value that reaches that scan decides
    whether an older artifact exists at all: adding one token pattern matching text an old body
    already contains is enough to make it fail its canonical check. ``CURRENT_RULES`` reads the
    live constants above, while :data:`SCAN_RULES_V2` is an independent copy of the values held by
    the releases that published schema 2 / epoch 4 / classifier 2, so the two separate the moment a
    rule is edited. :func:`era_rules` installs the resolved era for the duration of one read.

    A read consults all of these except ``max_extensionless_text_bytes``, which is gated off by
    ``verify_live_diff_text=False``; it is pinned anyway so a release that tightens it cannot move a
    historical body either. What pinning this data does NOT do is freeze the sanitizer's *code*: the
    classification algorithm and parser control flow are shared by every era. Rule values,
    including path prefixes, quoted-path escapes and output-marker shapes, are data here. An
    incompatible algorithm change still needs a versioned implementation and a new era.

    Tightening a rule is a two-step change: edit the constants above, then add a ``SCAN_RULES_V3``
    and the era row that writes it. ``SCAN_RULES_V2`` has to stay exactly as it is, since that
    object is what the artifacts published under it mean; ``tests/test_verifier_registry.py``
    compares the live rules against the registered current era by value, so only doing the first
    half of the change fails there.
    """

    classifier_version: int
    token_patterns: tuple[tuple[str, re.Pattern[str]], ...]
    auth_header_re: re.Pattern[str]
    bearer_re: re.Pattern[str]
    pem_boundary_re: re.Pattern[str]
    file_uri_re: re.Pattern[str]
    absolute_path_re: re.Pattern[str]
    sensitive_file_suffixes: frozenset[str]
    sensitive_exact_file_names: frozenset[str]
    sensitive_yaml_name_re: re.Pattern[str]
    allowed_text_suffixes: frozenset[str]
    allowed_extensionless_names: frozenset[str]
    yaml_text_suffixes: frozenset[str]
    raster_image_media_types: MappingProxyType[str, str]
    raster_image_evidence_re: re.Pattern[str]
    max_depth: int
    max_elements: int
    max_diff_path_candidates: int
    max_extensionless_text_bytes: int
    sensitive_file_prefixes: tuple[str, ...]
    attributes_file_name: str
    bounded_diff_text_suffixes: frozenset[str]
    basename_re: re.Pattern[str]
    basename_substitution: str
    basename_limit: int
    basename_fallback: str
    absolute_path_digest_length: int
    absolute_path_marker: str
    redacted_value_re: re.Pattern[str]
    redaction_marker: str
    git_path_escapes: MappingProxyType[str, int]

    @staticmethod
    def _pattern(pattern: re.Pattern[str]) -> str:
        return f"{pattern.flags:#x}:{pattern.pattern}"

    def descriptor(self) -> tuple[object, ...]:
        """Compare two rule sets by value, since equal compiled patterns are not one object."""
        return (
            self.classifier_version,
            tuple((category, self._pattern(pattern)) for category, pattern in self.token_patterns),
            self._pattern(self.auth_header_re),
            self._pattern(self.bearer_re),
            self._pattern(self.pem_boundary_re),
            self._pattern(self.file_uri_re),
            self._pattern(self.absolute_path_re),
            self._pattern(self.raster_image_evidence_re),
            tuple(sorted(self.sensitive_file_suffixes)),
            tuple(sorted(self.sensitive_exact_file_names)),
            self._pattern(self.sensitive_yaml_name_re),
            tuple(sorted(self.allowed_text_suffixes)),
            tuple(sorted(self.allowed_extensionless_names)),
            tuple(sorted(self.yaml_text_suffixes)),
            tuple(sorted(dict(self.raster_image_media_types).items())),
            self.max_depth,
            self.max_elements,
            self.max_diff_path_candidates,
            self.max_extensionless_text_bytes,
            self.sensitive_file_prefixes,
            self.attributes_file_name,
            tuple(sorted(self.bounded_diff_text_suffixes)),
            self._pattern(self.basename_re),
            self.basename_substitution,
            self.basename_limit,
            self.basename_fallback,
            self.absolute_path_digest_length,
            self.absolute_path_marker,
            self._pattern(self.redacted_value_re),
            self.redaction_marker,
            tuple(sorted(dict(self.git_path_escapes).items())),
        )


#: The rules as published by every release that wrote schema 2 / security epoch 4 / classifier 2.
#: Deliberately a copy rather than a reference to the constants above: reading history has to keep
#: working after those move, and this object is what "after" means for that era.
SCAN_RULES_V2 = SanitizerRules(
    classifier_version=2,
    token_patterns=(
        ("OPENAI_TOKEN", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b")),
        ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
        ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
        ("GOOGLE_API_KEY", re.compile(r"\bAIza[A-Za-z0-9_-]{20,}\b")),
    ),
    auth_header_re=re.compile(
        r"(?i)(?P<prefix>\b(?:proxy-)?authorization\s*[:=]\s*)(?P<value>[^\r\n]*)"
    ),
    bearer_re=re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    pem_boundary_re=re.compile(
        r"-{5}(?P<kind>BEGIN|END)[ \t]+"
        r"(?P<label>PRIVATE[ \t]+KEY|ENCRYPTED[ \t]+PRIVATE[ \t]+KEY|"
        r"RSA[ \t]+PRIVATE[ \t]+KEY|DSA[ \t]+PRIVATE[ \t]+KEY|"
        r"EC[ \t]+PRIVATE[ \t]+KEY|OPENSSH[ \t]+PRIVATE[ \t]+KEY)[ \t]*-{5}",
        re.IGNORECASE,
    ),
    file_uri_re=re.compile(r"(?i)\bfile://(?:localhost)?/(?:[^\s\x00\"'<>\\]|\\(?![\"']))+"),
    absolute_path_re=re.compile(
        r"(?<![\w+.:/~-])/(?!/)"
        r"(?:(?:[^\s\x00\"'<>|\\]|\\(?![\"']))+/)*"
        r"(?:[^\s\x00\"'<>|,;:)\\]|\\(?![\"']))*"
    ),
    sensitive_file_suffixes=frozenset({".pem", ".key", ".p12", ".pfx"}),
    sensitive_exact_file_names=frozenset(
        {".env", ".netrc", "id_rsa", "id_ed25519", "credentials", "secrets"}
    ),
    sensitive_yaml_name_re=re.compile(r"(?!x)x"),
    allowed_text_suffixes=frozenset(
        {
            ".py",
            ".pyi",
            ".md",
            ".rst",
            ".txt",
            ".toml",
            ".json",
            ".jsonl",
            ".sh",
            ".bash",
            ".sql",
            ".ini",
            ".cfg",
            ".conf",
            ".xml",
            ".html",
            ".css",
            ".js",
            ".mjs",
            ".cjs",
            ".ts",
            ".mts",
            ".cts",
            ".tsx",
            ".jsx",
            ".lock",
            ".mako",
        }
    ),
    allowed_extensionless_names=frozenset(
        {
            "justfile",
            "makefile",
            "dockerfile",
            ".gitignore",
            ".python-version",
            ".editorconfig",
            ".gitkeep",
        }
    ),
    yaml_text_suffixes=frozenset({".yaml", ".yml"}),
    raster_image_media_types=MappingProxyType(
        {
            ".jpeg": "image/jpeg",
            ".jpg": "image/jpeg",
            ".png": "image/png",
            ".webp": "image/webp",
        }
    ),
    raster_image_evidence_re=re.compile(
        r"binary image evidence\n"
        r"media_type: (?P<media_type>image/(?:jpeg|png|webp))\n"
        r"byte_size: (?P<byte_size>0|[1-9][0-9]*)\n"
        r"sha256: (?P<sha256>[0-9a-f]{64})\n"
    ),
    max_depth=32,
    max_elements=10_000,
    max_diff_path_candidates=128,
    max_extensionless_text_bytes=64 * 1024,
    sensitive_file_prefixes=(".env.",),
    attributes_file_name=".gitattributes",
    bounded_diff_text_suffixes=frozenset({".csv"}),
    basename_re=re.compile(r"[^A-Za-z0-9._-]"),
    basename_substitution="_",
    basename_limit=64,
    basename_fallback="path",
    absolute_path_digest_length=12,
    absolute_path_marker="<ABS_PATH:{basename}:{digest}>",
    redacted_value_re=re.compile(r"\[REDACTED(?:_[A-Z0-9_]+)?\]"),
    redaction_marker="[REDACTED_{category}]",
    git_path_escapes=MappingProxyType(
        {
            "a": 0x07,
            "b": 0x08,
            "t": 0x09,
            "n": 0x0A,
            "v": 0x0B,
            "f": 0x0C,
            "r": 0x0D,
            '"': 0x22,
            "\\": 0x5C,
        }
    ),
)

# Epoch 5 adds ordinary source-text suffixes without changing the classifier algorithm.
# Derive only from the frozen era, never from live constants: historical values stay fixed.
SCAN_RULES_EPOCH_5 = replace(
    SCAN_RULES_V2,
    allowed_text_suffixes=SCAN_RULES_V2.allowed_text_suffixes
    | frozenset(
        {
            ".c",
            ".h",
            ".cc",
            ".cpp",
            ".cxx",
            ".hpp",
            ".go",
            ".rs",
            ".java",
            ".kt",
            ".kts",
            ".swift",
            ".rb",
            ".cs",
        }
    ),
)

# Epoch 6 hardens auth-header matching (quoted/JSON values and annotation FPs), HTML closing tag
# exclusion on path redaction, and expanded secret-token patterns. Literals stay inline here so
# historical epochs never drift from the live rule constants.
SCAN_RULES_EPOCH_6 = replace(
    SCAN_RULES_EPOCH_5,
    token_patterns=(
        ("OPENAI_TOKEN", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b")),
        (
            "GITHUB_TOKEN",
            re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        ),
        ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
        ("GOOGLE_API_KEY", re.compile(r"\bAIza[A-Za-z0-9_-]{20,}\b")),
        (
            "SLACK_TOKEN",
            re.compile(r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]+-[A-Za-z0-9-]{10,})\b"),
        ),
        (
            "STRIPE_TOKEN",
            re.compile(r"\b(?:sk_live|sk_test|rk_live|rk_test|whsec)_[A-Za-z0-9]{16,}\b"),
        ),
        (
            "JWT",
            re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}\b"),
        ),
        (
            "CLOUD_CREDENTIAL",
            re.compile(
                r"\b(?:glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|"
                r"ya29\.[A-Za-z0-9_-]{16,}(?:\.[A-Za-z0-9_-]+)*|do[por]_v1_[a-f0-9]{32,}|"
                r"hf_[A-Za-z0-9]{20,}|hvs\.[A-Za-z0-9_-]{20,}|"
                r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|dapi[a-f0-9]{24,}|"
                r"LTAI[A-Za-z0-9]{12,})\b"
            ),
        ),
    ),
    auth_header_re=re.compile(
        r"(?i)(?P<prefix>\b(?:proxy-)?authorization(?:\\?[\"'])?\s*[:=]\s*(?P<openq>\\\"|\\'|[\"'])?)"
        r"(?P<value>"
        r"(?(openq)"
        r"(?:\[REDACTED(?:_[A-Z0-9_]+)?\]|(?:Bearer|Basic|Digest|Token|Api-?Key|OAuth|Negotiate|HOBA|Mutual|Bot|SSWS|AWS4-HMAC-SHA256)[ \t]+(?:[^\r\n\"'\\]|\\(?![\"']))+|(?!(?:true|false|null|none|undefined|required|optional|readonly|string|str|int|bool|float|bytes|any|object|dict|list)\b)[A-Za-z0-9._~+/=-]{6,})"
        r"|"
        r"(?:\[REDACTED(?:_[A-Z0-9_]+)?\]|(?:Bearer|Basic|Digest|Token|Api-?Key|OAuth|Negotiate|HOBA|Mutual|Bot|SSWS|AWS4-HMAC-SHA256)[ \t]+(?:[^\r\n\"'\\]|\\(?![\"']))+|(?!(?:true|false|null|undefined)\b)(?:(?=.*[0-9+/=-])[A-Za-z0-9._~+/=-]{8,}|[A-Za-z0-9+/=-]{16,})(?=$|[\r\n\s,;}\])\"'\\]))"
        r"))"
        r"(?(openq)(?=(?P=openq)))"
    ),
    absolute_path_re=re.compile(
        r"(?<![\w+.:/~<-])/(?!/)"
        r"(?:(?:[^\s\x00\"'<>|\\]|\\(?![\"']))+/)*"
        r"(?:[^\s\x00\"'<>|,;:)\\]|\\(?![\"']))*"
    ),
)

# Epoch 7 admits non-secret repository YAML and additional common UTF-8 source/config text
# suffixes under the same redaction scanner while blocking secret-named YAML files explicitly.
# Literals stay inline here so historical epochs never drift from the live rule constants.
SCAN_RULES_EPOCH_7 = replace(
    SCAN_RULES_EPOCH_6,
    sensitive_yaml_name_re=re.compile(
        r"^(?:\.?|.*\.)(?:secrets?|credentials?|vault)(?:\.[^.]+)*\.ya?ml$"
    ),
    allowed_text_suffixes=SCAN_RULES_EPOCH_6.allowed_text_suffixes
    | frozenset(
        {
            ".jsonc",
            ".yaml",
            ".yml",
            ".zsh",
            ".fish",
            ".ps1",
            ".psd1",
            ".psm1",
            ".service",
            ".timer",
            ".policy",
            ".nft",
            ".in",
            ".svg",
            ".scss",
            ".less",
            ".astro",
            ".vue",
            ".svelte",
            ".mod",
            ".sum",
            ".lark",
            ".patch",
            ".proto",
            ".cmake",
            ".mk",
        }
    ),
    yaml_text_suffixes=frozenset(),
)


#: The rules this release writes new artifacts under, read from the live constants, so a rule edit
#: above shows up here immediately and no longer moves any registered era. A read with no installed
#: era uses these, which is the safe direction: newest rules, never an older set by accident.
CURRENT_RULES = SanitizerRules(
    classifier_version=SCAN_CLASSIFIER_VERSION,
    token_patterns=KNOWN_TOKEN_PATTERNS,
    auth_header_re=AUTH_HEADER_RE,
    bearer_re=BEARER_RE,
    pem_boundary_re=PEM_PRIVATE_KEY_BOUNDARY_RE,
    file_uri_re=FILE_URI_RE,
    absolute_path_re=ABSOLUTE_PATH_RE,
    sensitive_file_suffixes=SENSITIVE_FILE_SUFFIXES,
    sensitive_exact_file_names=SENSITIVE_EXACT_FILE_NAMES,
    sensitive_yaml_name_re=SENSITIVE_YAML_NAME_RE,
    allowed_text_suffixes=ALLOWED_TEXT_SUFFIXES,
    allowed_extensionless_names=ALLOWED_EXTENSIONLESS_NAMES,
    yaml_text_suffixes=YAML_TEXT_SUFFIXES,
    raster_image_media_types=MappingProxyType(dict(RASTER_IMAGE_MEDIA_TYPES)),
    raster_image_evidence_re=RASTER_IMAGE_EVIDENCE_RE,
    max_depth=MAX_SANITIZE_DEPTH,
    max_elements=MAX_SANITIZE_ELEMENTS,
    max_diff_path_candidates=MAX_DIFF_PATH_CANDIDATES,
    max_extensionless_text_bytes=MAX_EXTENSIONLESS_TEXT_BYTES,
    sensitive_file_prefixes=(".env.",),
    attributes_file_name=".gitattributes",
    bounded_diff_text_suffixes=frozenset({".csv"}),
    basename_re=re.compile(r"[^A-Za-z0-9._-]"),
    basename_substitution="_",
    basename_limit=64,
    basename_fallback="path",
    absolute_path_digest_length=12,
    absolute_path_marker="<ABS_PATH:{basename}:{digest}>",
    redacted_value_re=re.compile(r"\[REDACTED(?:_[A-Z0-9_]+)?\]"),
    redaction_marker="[REDACTED_{category}]",
    git_path_escapes=MappingProxyType(
        {
            "a": 0x07,
            "b": 0x08,
            "t": 0x09,
            "n": 0x0A,
            "v": 0x0B,
            "f": 0x0C,
            "r": 0x0D,
            '"': 0x22,
            "\\": 0x5C,
        }
    ),
)

_ACTIVE_RULES: contextvars.ContextVar[SanitizerRules | None] = contextvars.ContextVar(
    "_ACTIVE_RULES", default=None
)
_VERIFIED_BOUNDED_DIFF_PATHS: contextvars.ContextVar[frozenset[str]] = contextvars.ContextVar(
    "_VERIFIED_BOUNDED_DIFF_PATHS", default=frozenset()
)


@contextlib.contextmanager
def verified_bounded_diff_paths(paths: frozenset[str]) -> Iterator[None]:
    """Bind paths whose actual Git/worktree versions the trusted collector validated.

    This authority is in memory only; no artifact or repository metadata can request it.
    Standalone scans still require a safe live file and historical reads use their era.
    """
    token = _VERIFIED_BOUNDED_DIFF_PATHS.set(paths)
    try:
        yield
    finally:
        _VERIFIED_BOUNDED_DIFF_PATHS.reset(token)


def active_rules() -> SanitizerRules:
    """Return the rules in force for the current read, defaulting to this release's rules."""
    rules = _ACTIVE_RULES.get()
    return CURRENT_RULES if rules is None else rules


@contextlib.contextmanager
def era_rules(rules: SanitizerRules) -> Iterator[SanitizerRules]:
    """Install one era's rules for everything read while the block runs.

    The binding is task- and thread-local, and it is entered by the loader from the artifact's own
    registered era, never from anything a stored body says.
    """
    token = _ACTIVE_RULES.set(rules)
    try:
        yield rules
    finally:
        _ACTIVE_RULES.reset(token)


@dataclass(frozen=True, slots=True)
class SanitizedText:
    text: str
    redactions: dict[str, int]


class ScanMode(Enum):
    PLAIN_TEXT = "plain_text"
    UNIFIED_DIFF = "unified_diff"


@dataclass(frozen=True, slots=True)
class ScanModeBinding:
    path: tuple[str | int, ...]
    mode: ScanMode


@dataclass(frozen=True, slots=True)
class ScanModeManifest:
    classifier_version: int
    bindings: tuple[ScanModeBinding, ...]
    _modes: MappingProxyType[tuple[str | int, ...], ScanMode] = field(
        init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        if self.classifier_version not in SUPPORTED_SCAN_CLASSIFIER_VERSIONS:
            raise SecurityError("scan mode classifier version is invalid")
        modes: dict[tuple[str | int, ...], ScanMode] = {}
        for binding in self.bindings:
            if not isinstance(binding, ScanModeBinding) or not isinstance(binding.mode, ScanMode):
                raise SecurityError("scan mode manifest contains an invalid binding")
            if binding.path in modes:
                raise SecurityError("scan mode manifest contains duplicate paths")
            modes[binding.path] = binding.mode
        object.__setattr__(self, "_modes", MappingProxyType(modes))

    def mode_for(self, path: tuple[str | int, ...]) -> ScanMode:
        mode = self._modes.get(path)
        if mode is None:
            raise SecurityError("scan mode manifest is missing a text path")
        return mode


def paths_overlap(first: Path, second: Path) -> bool:
    return first == second or first.is_relative_to(second) or second.is_relative_to(first)


def validate_no_symlink_ancestors(path: Path, description: str) -> None:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for component in absolute.parts[1:]:
        current /= component
        try:
            current_stat = current.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise RunnerError(
                REPOSITORY_VALIDATION_FAILED, f"unable to inspect {description} ancestors"
            ) from exc
        if stat.S_ISLNK(current_stat.st_mode):
            raise RunnerError(REPOSITORY_VALIDATION_FAILED, f"{description} has a symlink ancestor")
        if not stat.S_ISDIR(current_stat.st_mode):
            raise RunnerError(
                REPOSITORY_VALIDATION_FAILED,
                f"{description} has a non-directory path component",
            )


def is_safe_repository_name(value: object) -> bool:
    return (
        isinstance(value, str)
        and value not in {".", ".."}
        and REPOSITORY_NAME_RE.fullmatch(value) is not None
    )


def repository_display_name(name: str) -> str:
    """Keep portable artifact names without restricting the actual directory name."""
    if is_safe_repository_name(name):
        return name
    if (
        not name
        or name in {".", ".."}
        or any(
            ord(character) < 32 or ord(character) == 127 or character in {"/", "\ufeff"}
            for character in name
        )
    ):
        raise RunnerError(REPOSITORY_VALIDATION_FAILED, "target repository path is invalid")
    try:
        digest = hashlib.sha256(name.encode("utf-8", errors="strict")).hexdigest()[:16]
    except UnicodeEncodeError as exc:
        raise RunnerError(
            REPOSITORY_VALIDATION_FAILED, "target repository path is invalid"
        ) from exc
    prefix = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip("._-")[:64] or "repository"
    return f"{prefix}-{digest}"


def canonical_owned_directory(path: Path, description: str, error: str) -> Path:
    try:
        if not path.is_absolute() or ".." in path.parts:
            raise RunnerError(REPOSITORY_VALIDATION_FAILED, error)
        validate_no_symlink_ancestors(path, description)
        candidate_stat = path.lstat()
        if stat.S_ISLNK(candidate_stat.st_mode) or not stat.S_ISDIR(candidate_stat.st_mode):
            raise RunnerError(REPOSITORY_VALIDATION_FAILED, error)
        if candidate_stat.st_uid != os.getuid():
            raise RunnerError(REPOSITORY_VALIDATION_FAILED, error)
        canonical = path.resolve(strict=True)
        if canonical != path:
            raise RunnerError(REPOSITORY_VALIDATION_FAILED, error)
        return canonical
    except (OSError, RuntimeError, ValueError) as exc:
        raise RunnerError(REPOSITORY_VALIDATION_FAILED, error) from exc


_KNOWN_PEM_BOUNDARY_PATTERNS: frozenset[str] = frozenset(
    {
        (
            r"-{5}(?P<kind>BEGIN|END)[ \t]+"
            r"(?P<label>PRIVATE[ \t]+KEY|ENCRYPTED[ \t]+PRIVATE[ \t]+KEY|"
            r"RSA[ \t]+PRIVATE[ \t]+KEY|DSA[ \t]+PRIVATE[ \t]+KEY|"
            r"EC[ \t]+PRIVATE[ \t]+KEY|OPENSSH[ \t]+PRIVATE[ \t]+KEY)[ \t]*-{5}"
        ),
    }
)
_KNOWN_AUTH_HEADER_PATTERNS: frozenset[str] = frozenset(
    {
        r"(?i)(?P<prefix>\b(?:proxy-)?authorization\s*[:=]\s*)(?P<value>[^\r\n]*)",
        (
            r"(?i)(?P<prefix>\b(?:proxy-)?authorization(?:\\?[\"'])?\s*[:=]\s*(?P<openq>\\\"|\\'|[\"'])?)"
            r"(?P<value>"
            r"(?(openq)"
            r"(?:\[REDACTED(?:_[A-Z0-9_]+)?\]|(?:Bearer|Basic|Digest|Token|Api-?Key|OAuth|Negotiate|HOBA|Mutual|Bot|SSWS|AWS4-HMAC-SHA256)[ \t]+(?:[^\r\n\"'\\]|\\(?![\"']))+|(?!(?:true|false|null|none|undefined|required|optional|readonly|string|str|int|bool|float|bytes|any|object|dict|list)\b)[A-Za-z0-9._~+/=-]{6,})"
            r"|"
            r"(?:\[REDACTED(?:_[A-Z0-9_]+)?\]|(?:Bearer|Basic|Digest|Token|Api-?Key|OAuth|Negotiate|HOBA|Mutual|Bot|SSWS|AWS4-HMAC-SHA256)[ \t]+(?:[^\r\n\"'\\]|\\(?![\"']))+|(?!(?:true|false|null|undefined)\b)(?:(?=.*[0-9+/=-])[A-Za-z0-9._~+/=-]{8,}|[A-Za-z0-9+/=-]{16,})(?=$|[\r\n\s,;}\])\"'\\]))"
            r"))"
            r"(?(openq)(?=(?P=openq)))"
        ),
    }
)
_KNOWN_BEARER_PATTERNS: frozenset[str] = frozenset({r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"})
_KNOWN_FILE_URI_PATTERNS: frozenset[str] = frozenset(
    {r"(?i)\bfile://(?:localhost)?/(?:[^\s\x00\"'<>\\]|\\(?![\"']))+"}
)
_KNOWN_TOKEN_LITERAL_GUARDS: dict[str, tuple[str, ...]] = {
    r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b": ("sk-",),
    r"\bgh[pousr]_[A-Za-z0-9]{20,}\b": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b": (
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
    ),
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b": ("AKIA", "ASIA"),
    r"\bAIza[A-Za-z0-9_-]{20,}\b": ("AIza",),
    r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]+-[A-Za-z0-9-]{10,})\b": ("xox", "xapp-"),
    r"\b(?:sk_live|sk_test|rk_live|rk_test|whsec)_[A-Za-z0-9]{16,}\b": (
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "rk_test_",
        "whsec_",
    ),
    r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,}\b": ("eyJ",),
    (
        r"\b(?:glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|"
        r"ya29\.[A-Za-z0-9_-]{16,}(?:\.[A-Za-z0-9_-]+)*|do[por]_v1_[a-f0-9]{32,}|"
        r"hf_[A-Za-z0-9]{20,}|hvs\.[A-Za-z0-9_-]{20,}|"
        r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|dapi[a-f0-9]{24,}|"
        r"LTAI[A-Za-z0-9]{12,})\b"
    ): (
        "glpat-",
        "npm_",
        "pypi-",
        "ya29.",
        "dop_v1_",
        "doo_v1_",
        "dor_v1_",
        "hf_",
        "hvs.",
        "SG.",
        "dapi",
        "LTAI",
    ),
}


@dataclass(frozen=True, slots=True)
class _FastRules:
    auth_marker: str
    bearer_replacement: str
    file_uri_marker: str
    pem_literal_guard: str | None
    auth_ascii_guard: str | None
    bearer_ascii_guard: str | None
    file_uri_guard: str | None
    pattern_entries: tuple[tuple[str, re.Pattern[str], str, tuple[str, ...] | None], ...]


_FAST_RULES_CACHE: dict[int, tuple[weakref.ref[SanitizerRules], _FastRules]] = {}


def _fast_rules(rules: SanitizerRules) -> _FastRules:
    key = id(rules)
    cached = _FAST_RULES_CACHE.get(key)
    if cached is not None and cached[0]() is rules:
        return cached[1]
    auth_marker = rules.redaction_marker.format(category="AUTH")
    bearer_replacement = "Bearer " + rules.redaction_marker.format(category="BEARER")
    file_uri_marker = rules.redaction_marker.format(category="FILE_URI")
    pem_literal_guard = (
        "-----"
        if (
            rules.pem_boundary_re.pattern in _KNOWN_PEM_BOUNDARY_PATTERNS
            and not (rules.pem_boundary_re.flags & re.VERBOSE)
        )
        else None
    )
    auth_ascii_guard = (
        "authorization"
        if (
            rules.auth_header_re.pattern in _KNOWN_AUTH_HEADER_PATTERNS
            and not (rules.auth_header_re.flags & re.VERBOSE)
        )
        else None
    )
    bearer_ascii_guard = (
        "bearer"
        if (
            rules.bearer_re.pattern in _KNOWN_BEARER_PATTERNS
            and not (rules.bearer_re.flags & re.VERBOSE)
        )
        else None
    )
    file_uri_guard = (
        "://"
        if (
            rules.file_uri_re.pattern in _KNOWN_FILE_URI_PATTERNS
            and not (rules.file_uri_re.flags & re.VERBOSE)
        )
        else None
    )
    pattern_entries = tuple(
        (
            category,
            pattern,
            rules.redaction_marker.format(category=category),
            (
                _KNOWN_TOKEN_LITERAL_GUARDS.get(pattern.pattern)
                if not (pattern.flags & (re.IGNORECASE | re.VERBOSE))
                else None
            ),
        )
        for category, pattern in rules.token_patterns
    )
    fast = _FastRules(
        auth_marker=auth_marker,
        bearer_replacement=bearer_replacement,
        file_uri_marker=file_uri_marker,
        pem_literal_guard=pem_literal_guard,
        auth_ascii_guard=auth_ascii_guard,
        bearer_ascii_guard=bearer_ascii_guard,
        file_uri_guard=file_uri_guard,
        pattern_entries=pattern_entries,
    )

    def _evict(dead_ref: weakref.ref[SanitizerRules], cache_key: int = key) -> None:
        current = _FAST_RULES_CACHE.get(cache_key)
        if current is not None and current[0] is dead_ref:
            _FAST_RULES_CACHE.pop(cache_key, None)

    _FAST_RULES_CACHE[key] = (weakref.ref(rules, _evict), fast)
    return fast


def _fast_basename_from_raw(raw_path: str) -> str:
    """Match ``PurePosixPath(raw_path).name`` without allocating a path object on the hot path."""
    stripped = raw_path.rstrip("/")
    if not stripped:
        return ""
    idx = stripped.rfind("/")
    tail = stripped[idx + 1 :] if idx >= 0 else stripped
    if tail == ".":
        return PurePosixPath(stripped).name
    return tail


def _normalize_pem_label(raw: str) -> str:
    return " ".join(raw.upper().split())


def _contains_complete_private_key_block(text: str, rules: SanitizerRules | None = None) -> bool:
    if rules is None:
        rules = active_rules()
    fast = _fast_rules(rules)
    if fast.pem_literal_guard is not None and fast.pem_literal_guard not in text:
        return False
    open_boundaries: dict[str, int] = {}
    for boundary in rules.pem_boundary_re.finditer(text):
        label = _normalize_pem_label(boundary.group("label"))
        if boundary.group("kind").upper() == "BEGIN":
            open_boundaries[label] = boundary.end()
            continue
        start = open_boundaries.pop(label, None)
        if start is None:
            continue
        body = text[start : boundary.start()]
        if ("\n" in body or "\r" in body) and any(line.strip() for line in body.splitlines()):
            return True
    return False


def _has_unclosed_secret_boundary(text: str) -> bool:
    """Report whether a private-key opener in ``text`` has no matching closer inside it.

    ``_contains_complete_private_key_block`` can only refuse a block it can see end to end. When a
    body is cut to a read budget, the closing marker of a key that started earlier falls outside the
    retained prefix, so the prefix -- most of the base64 key material -- reads as ordinary text and
    would be published by a caller that trusts "no complete block found". This is the check that
    caller needs: an opener without a closer means the retained text is a *slice* of a protected
    structure, which is not the same as proof that it is safe. Openers are counted rather than
    remembered by label, because a second block opened under the same label is as unclosed as the
    first.
    """
    rules = active_rules()
    fast = _fast_rules(rules)
    if fast.pem_literal_guard is not None and fast.pem_literal_guard not in text:
        return False
    open_counts: dict[str, int] = {}
    for boundary in rules.pem_boundary_re.finditer(text):
        label = _normalize_pem_label(boundary.group("label"))
        if boundary.group("kind").upper() == "BEGIN":
            open_counts[label] = open_counts.get(label, 0) + 1
            continue
        open_counts[label] = max(0, open_counts.get(label, 0) - 1)
    return any(count > 0 for count in open_counts.values())


# A credential marker whose value runs to the very last retained byte. Every complete credential ends
# in whitespace or punctuation and is redacted where it sits, so a value that stops at the end of the
# text is one the reader ran out of budget for: the cut went through it. Length is deliberately not
# part of the test. Three of the four token rules match an unbounded tail and would redact a long
# slice, but ``AKIA``/``ASIA`` are a fixed 16 characters behind a word boundary, so a slice of 17 or
# more satisfies neither that rule nor any length floor -- and "this run reaches the cut" is the whole
# signal either way. The marker is anchored at a word boundary and matched case-sensitively apart from
# ``bearer``, so ordinary words that merely spell a prefix cannot trigger it.
#
# This is written as a strip plus a bounded marker scan rather than as one ``marker run \Z``
# expression, because it runs over a retained prefix of a file supplied by whoever is being audited.
# An unbounded character run in front of an end anchor costs a backtracking pass per marker candidate
# in the text: measured on a 750 201-character prefix holding 150 000 ``=AKIA`` candidates the combined
# pattern took 170 s to answer ``None``, and 27 s at 300 201 characters, while the sanitizer that reads
# the same bytes takes 0.03 s. Stripping the run and then scanning it once, with no quantifier left to
# backtrack, keeps the answer identical and the cost linear.
_CREDENTIAL_RUN_CHARACTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~+/=-"
# The marker alone, no value: the run is found by stripping characters off the end instead, so nothing
# has to be repeated in front of an anchor. A marker is a straddle only when the run that follows it
# reaches the last character, which is what the bounds on the scan below decide.
_CREDENTIAL_MARKER_RE = re.compile(
    r"\b(?:sk-(?:proj-)?|gh[pousr]_|github_pat_|AIza|(?:AKIA|ASIA)|(?i:bearer)\s|"
    r"xox[baprs]-|xapp-|(?:sk|rk)_(?:live|test)_|whsec_|eyJ|"
    r"glpat-|npm_|pypi-|ya29\.|do[por]_v1_|hf_|hvs\.|SG\.|dapi|LTAI)"
)
# Only this much of the text in front of the run is worth looking at: a marker that ends at or after the
# run starts either sits inside the run or is one of these few characters away from it, and a credential
# whose value was broken by anything else -- a line wrap, a run of spaces -- is not something the cut
# went through, and the token patterns' own coverage decides it.
_CREDENTIAL_MARKER_WINDOW = 64


def _ends_in_truncated_credential(text: str) -> bool:
    """Whether the text's last characters are a credential value that ends where the text does."""
    cut = len(text.rstrip(_CREDENTIAL_RUN_CHARACTERS))
    if cut == len(text):
        return False
    offset = max(0, cut - _CREDENTIAL_MARKER_WINDOW)
    # A marker whose value is entirely gone -- the cut fell on the character right after it -- counts
    # too for every marker ending in a run character (`sk-proj-`, `ghp_`, `AIza`, `AKIA`), because those
    # characters are themselves the run the strip found. `bearer` plus its space is the exception: the
    # whitespace is not a run character, so no run reaches the end and the body is published. Nothing of
    # the value was retained in either shape; the difference is only how conservatively each is read.
    return any(
        marker.end() + offset >= cut for marker in _CREDENTIAL_MARKER_RE.finditer(text[offset:])
    )


# The two shapes a truncated read can cut through, named so a caller can file a refusal without
# re-deriving the classification. They are exported as constants rather than bare strings because the
# caller keys a reason table on them and a drifted literal would turn a deliberate refusal into a
# crash -- which is the failure this module's callers have already been bitten by once.
SECRET_BOUNDARY_CUTOFF = "private key boundary"
CREDENTIAL_CUTOFF = "credential"
SECRET_CUTOFF_KINDS = (SECRET_BOUNDARY_CUTOFF, CREDENTIAL_CUTOFF)


def truncated_secret_boundary(text: str) -> str | None:
    """Name the sensitive structure the text cuts off, or ``None`` when it cuts off none.

    Two shapes are detectable from the retained prefix alone: a private-key block whose closer is
    beyond the cut, and a credential whose value runs up to the cut. Both mean the same thing -- the
    prefix is part of a secret that cannot be evaluated -- so a caller withholding a truncated read
    should withhold it either way.

    This is a predicate about a *slice*, asked by the reader before the sanitizer ever sees the body;
    it is not a redaction rule and so is deliberately absent from :class:`SanitizerRules`. A stored
    artifact was truncated by the release that wrote it, and no read re-runs this check over it.
    """
    if _has_unclosed_secret_boundary(text):
        return SECRET_BOUNDARY_CUTOFF
    if _ends_in_truncated_credential(text):
        return CREDENTIAL_CUTOFF
    return None


def _reject_complete_private_key_block(text: str) -> None:
    if _contains_complete_private_key_block(text):
        raise SecurityError("PEM credential boundary cannot be proven")


def _normalize_leading_bom(text: str) -> str:
    normalized = text[1:] if text.startswith("\ufeff") else text
    if "\ufeff" in normalized:
        raise SecurityError("UTF-8 BOM is allowed only once at the beginning")
    return normalized


def _is_redacted_value(raw: str, rules: SanitizerRules | None = None) -> bool:
    if rules is None:
        rules = active_rules()
    value = raw.strip().strip("\"'")
    return rules.redacted_value_re.fullmatch(value) is not None


def _assert_no_residual_credentials(text: str, rules: SanitizerRules | None = None) -> None:
    if rules is None:
        rules = active_rules()
    fast = _fast_rules(rules)
    lowered = (
        text.lower()
        if (
            (fast.auth_ascii_guard is not None or fast.bearer_ascii_guard is not None)
            and text.isascii()
        )
        else None
    )
    if fast.auth_ascii_guard is None or lowered is None or fast.auth_ascii_guard in lowered:
        for match in rules.auth_header_re.finditer(text):
            if not _is_redacted_value(match.group("value"), rules):
                raise SecurityError("text contains a residual authorization credential")
    if (
        fast.bearer_ascii_guard is None or lowered is None or fast.bearer_ascii_guard in lowered
    ) and rules.bearer_re.search(text):
        raise SecurityError("text contains a residual bearer credential")
    for _category, pattern, _marker, guards in fast.pattern_entries:
        if guards is not None:
            for literal in guards:
                if literal in text:
                    break
            else:
                continue
        if pattern.search(text):
            raise SecurityError("text contains a residual credential pattern")


def _redact_credentials(
    text: str, counts: Counter[str], rules: SanitizerRules | None = None
) -> str:
    if rules is None:
        rules = active_rules()
    if _contains_complete_private_key_block(text, rules):
        raise SecurityError("PEM credential boundary cannot be proven")
    fast = _fast_rules(rules)
    redacted = text
    changed = False
    lowered = (
        redacted.lower()
        if (
            (fast.auth_ascii_guard is not None or fast.bearer_ascii_guard is not None)
            and redacted.isascii()
        )
        else None
    )

    if fast.auth_ascii_guard is None or lowered is None or fast.auth_ascii_guard in lowered:
        auth_hit = False
        redacted_value_re = rules.redacted_value_re
        auth_marker = fast.auth_marker

        def authorization(match: re.Match[str]) -> str:
            nonlocal auth_hit
            value = match.group("value").strip().strip("\"'")
            if redacted_value_re.fullmatch(value) is not None:
                return match.group(0)
            auth_hit = True
            counts["AUTH"] += 1
            return match.group("prefix") + auth_marker

        redacted = rules.auth_header_re.sub(authorization, redacted)
        if auth_hit:
            changed = True
            lowered = (
                redacted.lower()
                if (fast.bearer_ascii_guard is not None and redacted.isascii())
                else None
            )

    if fast.bearer_ascii_guard is None or lowered is None or fast.bearer_ascii_guard in lowered:
        redacted, replacements = rules.bearer_re.subn(fast.bearer_replacement, redacted)
        if replacements:
            counts["BEARER"] += replacements
            changed = True

    for category, pattern, marker, guards in fast.pattern_entries:
        if guards is not None:
            for literal in guards:
                if literal in redacted:
                    break
            else:
                continue
        redacted, replacements = pattern.subn(marker, redacted)
        if replacements:
            counts[category] += replacements
            changed = True

    if changed:
        _assert_no_residual_credentials(redacted, rules)
    return redacted


def _component_suffix(component: str) -> str:
    """Use the pre-3.14 POSIX suffix semantics pinned by existing sanitizer eras.

    This is a hot path: diff header classification calls it once per path component
    per candidate, so constructing a ``PurePosixPath`` here dominated large-path runs.
    Unlike Python 3.14's pathlib, a trailing dot is not a suffix here.
    """
    name = "" if component == "." else component
    index = name.rfind(".")
    if 0 < index < len(name) - 1:
        return name[index:]
    return ""


def _is_sensitive_path_component(component: str) -> bool:
    rules = active_rules()
    lowered = component.lower()
    return (
        lowered in rules.sensitive_exact_file_names
        or lowered.startswith(rules.sensitive_file_prefixes)
        or _component_suffix(lowered) in rules.sensitive_file_suffixes
        or rules.sensitive_yaml_name_re.fullmatch(lowered) is not None
    )


def _safe_basename(raw_path: str, rules: SanitizerRules | None = None) -> str:
    if rules is None:
        rules = active_rules()
    basename = _fast_basename_from_raw(raw_path)
    safe = rules.basename_re.sub(rules.basename_substitution, basename)[: rules.basename_limit]
    if not safe:
        return rules.basename_fallback
    lowered = safe.lower()
    if (
        lowered in rules.sensitive_exact_file_names
        or lowered.startswith(rules.sensitive_file_prefixes)
        or _component_suffix(lowered) in rules.sensitive_file_suffixes
        or rules.sensitive_yaml_name_re.fullmatch(lowered) is not None
    ):
        return rules.basename_fallback
    return safe


def _redact_absolute_paths(
    text: str,
    counts: Counter[str],
    *,
    repository_root: Path | None,
    explicit_paths: tuple[Path, ...],
    rules: SanitizerRules | None = None,
) -> str:
    if rules is None:
        rules = active_rules()
    fast = _fast_rules(rules)
    redacted = text
    if fast.file_uri_guard is None or fast.file_uri_guard in redacted:
        redacted, file_uri_count = rules.file_uri_re.subn(fast.file_uri_marker, redacted)
        if file_uri_count:
            counts["FILE_URI"] += file_uri_count
    # A tuple is (original, replacement, is_security_replacement): removing the
    # repository's own root prefix is deterministic relativization of in-repo
    # paths, not a security disclosure event, and must not inflate the count.
    replacements: list[tuple[str, str, bool]] = []
    if repository_root is not None:
        repository = os.fspath(repository_root)
        if repository.rstrip(os.sep):
            if not repository.endswith(os.sep):
                replacements.append((repository + os.sep, "", False))
            replacements.append((repository, ".", False))
    for path in explicit_paths:
        raw_path = os.fspath(path)
        if raw_path.rstrip(os.sep):
            replacements.append((raw_path, _safe_basename(raw_path, rules), True))
    if len(replacements) > 1:
        replacements.sort(key=lambda item: len(item[0]), reverse=True)
    for original, replacement, is_security_replacement in replacements:
        if not original or original not in redacted:
            continue
        trailing = "" if original.endswith(os.sep) else r"(?![\w.-])"
        boundary = re.compile(rf"(?<![\w+.:/~<-]){re.escape(original)}{trailing}")
        redacted, occurrences = boundary.subn(lambda _match, target=replacement: target, redacted)
        if is_security_replacement and occurrences:
            counts["ABSOLUTE_PATH"] += occurrences

    if "/" not in redacted:
        return redacted

    digest_len = rules.absolute_path_digest_length
    abs_marker = rules.absolute_path_marker
    basename_cache: dict[str, str] = {}

    def generic_path(match: re.Match[str]) -> str:
        raw = match.group(0)
        if raw in {"/", "//"}:
            return raw
        digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:digest_len]
        counts["ABSOLUTE_PATH"] += 1
        basename = basename_cache.get(raw)
        if basename is None:
            basename = _safe_basename(raw, rules)
            if len(basename_cache) < 4096:
                basename_cache[raw] = basename
        return abs_marker.format(basename=basename, digest=digest)

    return rules.absolute_path_re.sub(generic_path, redacted)


def is_yaml_content_path(relative_path: str) -> bool:
    """Return whether a repository path has an unsupported YAML suffix."""
    if not isinstance(relative_path, str):
        return False
    yaml_suffixes = active_rules().yaml_text_suffixes
    if not yaml_suffixes:
        return False
    return _component_suffix(_fast_basename_from_raw(relative_path)).lower() in yaml_suffixes


def classify_scan_mode(relative_path: str) -> ScanMode:
    if not isinstance(relative_path, str) or not relative_path:
        raise SecurityError("scan mode path is missing")
    rules = active_rules()
    if rules.yaml_text_suffixes:
        name = _fast_basename_from_raw(relative_path)
        if _component_suffix(name).lower() in rules.yaml_text_suffixes:
            raise SecurityError(YAML_CONTENT_REFUSED)
    if (
        "\x00" in relative_path
        or "\r" in relative_path
        or "\n" in relative_path
        or "\ufeff" in relative_path
    ):
        raise SecurityError("scan mode path contains an unsupported character")
    if (
        relative_path.startswith("/")
        or "//" in relative_path
        or relative_path.endswith("/")
        or relative_path in {".", ".."}
        or relative_path.startswith(("./", "../"))
        or relative_path.endswith(("/.", "/.."))
        or "/./" in relative_path
        or "/../" in relative_path
    ):
        path = PurePosixPath(relative_path)
        if path.is_absolute() or ".." in path.parts or path.as_posix() != relative_path:
            raise SecurityError("scan mode path is not a canonical relative path")
    if not is_relevant_text_path(relative_path):
        raise SecurityError("scan mode path is not an approved text path")
    return ScanMode.PLAIN_TEXT


def _is_explicit_bounded_diff_text_path(relative_path: str) -> bool:
    rules = active_rules()
    name = _fast_basename_from_raw(relative_path)
    return (
        name == rules.attributes_file_name
        or _component_suffix(name).lower() in rules.bounded_diff_text_suffixes
    )


def _validate_bounded_diff_text(
    relative_path: str,
    repository_root: Path | None,
) -> None:
    path = PurePosixPath(relative_path)
    rules = active_rules()
    is_bounded_suffix = path.suffix.lower() in rules.bounded_diff_text_suffixes
    is_gitattributes = path.name == rules.attributes_file_name
    if not path.parts or not (is_bounded_suffix or is_gitattributes):
        raise SecurityError("scan mode path is not an approved text path")
    if is_bounded_suffix:
        if any(_is_sensitive_path_component(part) for part in path.parts):
            raise SecurityError("scan mode path is not an approved text path")
    elif is_sensitive_repository_path(relative_path):
        raise SecurityError("scan mode path is not an approved text path")
    if repository_root is None:
        raise SecurityError("scan mode path is not an approved text path")
    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        directory_descriptor = os.open(repository_root, directory_flags)
    except OSError as exc:
        raise SecurityError("extensionless text repository root is unavailable") from exc
    descriptor: int | None = None
    try:
        for component in path.parts[:-1]:
            try:
                component_stat = os.stat(
                    component,
                    dir_fd=directory_descriptor,
                    follow_symlinks=False,
                )
                if stat.S_ISLNK(component_stat.st_mode):
                    raise SecurityError("extensionless text has a symlink path component")
                if not stat.S_ISDIR(component_stat.st_mode):
                    raise SecurityError("extensionless text has a non-directory path component")
                next_descriptor = os.open(component, directory_flags, dir_fd=directory_descriptor)
            except OSError as exc:
                raise SecurityError("extensionless text directory open failed") from exc
            os.close(directory_descriptor)
            directory_descriptor = next_descriptor
        try:
            candidate = os.stat(
                path.parts[-1],
                dir_fd=directory_descriptor,
                follow_symlinks=False,
            )
            if stat.S_ISLNK(candidate.st_mode):
                raise SecurityError("extensionless text symlink refused")
            if not stat.S_ISREG(candidate.st_mode):
                raise SecurityError("extensionless text non-regular file refused")
            if candidate.st_size > active_rules().max_extensionless_text_bytes:
                raise SecurityError("extensionless text exceeds the file size limit")
            file_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(path.parts[-1], file_flags, dir_fd=directory_descriptor)
            opened = os.fstat(descriptor)
        except OSError as exc:
            raise SecurityError("extensionless text file open failed") from exc
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
            candidate.st_dev,
            candidate.st_ino,
        ):
            raise SecurityError("extensionless text changed during safe open")
        chunks: list[bytes] = []
        remaining = active_rules().max_extensionless_text_bytes + 1
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
        raw = b"".join(chunks)
        if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (
            opened.st_dev,
            opened.st_ino,
            opened.st_size,
            opened.st_mtime_ns,
        ) or len(raw) != opened.st_size:
            raise SecurityError("extensionless text changed while reading")
        if b"\0" in raw:
            raise SecurityError("extensionless text binary content refused")
        try:
            raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise SecurityError("extensionless text is not valid UTF-8") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(directory_descriptor)


def _classify_diff_scan_mode(
    relative_path: str,
    repository_root: Path | None,
    *,
    verify_live_diff_text: bool = True,
) -> ScanMode:
    requires_validation = _is_explicit_bounded_diff_text_path(relative_path)
    try:
        mode = classify_scan_mode(relative_path)
    except SecurityError as exc:
        if str(exc) != "scan mode path is not an approved text path":
            raise
        if is_extensionless_text_candidate(relative_path):
            return ScanMode.PLAIN_TEXT
        mode = ScanMode.PLAIN_TEXT
        requires_validation = True
    if (
        mode is ScanMode.PLAIN_TEXT
        and requires_validation
        and verify_live_diff_text
        and not (
            _is_explicit_bounded_diff_text_path(relative_path)
            and not is_sensitive_repository_path(relative_path)
            and relative_path in _VERIFIED_BOUNDED_DIFF_PATHS.get()
        )
    ):
        _validate_bounded_diff_text(relative_path, repository_root)
    return mode


def _diff_line_text(line: str) -> str:
    if line.endswith("\n"):
        line = line[:-1]
        if line.endswith("\r"):
            line = line[:-1]
    return line


def _split_quoted_git_path_atom(raw: str) -> tuple[str, str]:
    if not raw.startswith('"'):
        raise SecurityError("Git path atom is not quoted")
    index = 1
    while index < len(raw):
        character = raw[index]
        if character == "\\":
            if index + 1 >= len(raw):
                raise SecurityError("Git path atom has an incomplete escape")
            index += 2
            continue
        if character == '"':
            return raw[: index + 1], raw[index + 1 :]
        if character in "\x00\r\n":
            raise SecurityError("Git path atom contains an unescaped control character")
        index += 1
    raise SecurityError("Git path atom has an unterminated quote")


def _decode_git_path_atom(raw: str) -> str:
    if not raw:
        raise SecurityError("Git path atom is empty")
    if not raw.startswith('"'):
        if any(character in raw for character in ('"', "\\", "\x00", "\r", "\n", "\t")):
            raise SecurityError("Git path atom contains an invalid unquoted character")
        encoded = raw.encode("utf-8", errors="strict")
    else:
        quoted, remainder = _split_quoted_git_path_atom(raw)
        if remainder:
            raise SecurityError("Git path atom has trailing data")
        encoded_bytes = bytearray()
        payload = quoted[1:-1]
        index = 0
        while index < len(payload):
            character = payload[index]
            if character != "\\":
                if character == '"' or character in "\x00\r\n":
                    raise SecurityError("Git path atom contains an invalid quoted character")
                encoded_bytes.extend(character.encode("utf-8", errors="strict"))
                index += 1
                continue
            index += 1
            if index >= len(payload):
                raise SecurityError("Git path atom has an incomplete escape")
            escaped = payload[index]
            if escaped in active_rules().git_path_escapes:
                encoded_bytes.append(active_rules().git_path_escapes[escaped])
                index += 1
                continue
            if escaped not in "01234567":
                raise SecurityError("Git path atom has an invalid escape")
            digits = escaped
            index += 1
            while index < len(payload) and len(digits) < 3 and payload[index] in "01234567":
                digits += payload[index]
                index += 1
            value = int(digits, 8)
            if value > 0xFF:
                raise SecurityError("Git path atom has an invalid octal escape")
            encoded_bytes.append(value)
        encoded = bytes(encoded_bytes)
    if b"\x00" in encoded:
        raise SecurityError("Git path atom contains a forbidden NUL")
    try:
        return encoded.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SecurityError("Git path atom is not valid UTF-8") from exc


def _parse_single_git_path_atom(raw: str, *, allow_trailing_tab: bool) -> str:
    if raw.startswith('"'):
        atom, remainder = _split_quoted_git_path_atom(raw)
    elif "\t" in raw:
        atom, suffix = raw.split("\t", 1)
        remainder = "\t" + suffix
    else:
        atom, remainder = raw, ""
    allowed_remainders = {"", "\t"} if allow_trailing_tab else {""}
    if remainder not in allowed_remainders:
        raise SecurityError("Git path atom has unsupported trailing data")
    return _decode_git_path_atom(atom)


def _diff_prefixed_path(
    raw: str,
    prefix: str,
    repository_root: Path | None,
    *,
    verify_live_diff_text: bool = True,
) -> str:
    if not raw.startswith(prefix) or len(raw) == len(prefix):
        raise SecurityError("unified diff path prefix is invalid")
    relative = raw[len(prefix) :]
    _classify_diff_scan_mode(relative, repository_root, verify_live_diff_text=verify_live_diff_text)
    return relative


def _diff_git_path_candidates(
    raw: str,
    repository_root: Path | None,
    *,
    verify_live_diff_text: bool = True,
) -> tuple[tuple[str, str], ...]:
    raw_pairs: list[tuple[str, str]] = []
    if raw.startswith('"'):
        first, remainder = _split_quoted_git_path_atom(raw)
        if not remainder.startswith(" ") or len(remainder) == 1:
            raise SecurityError("unified diff file boundary paths are invalid")
        raw_pairs.append((first, remainder[1:]))
    else:
        for marker in (" b/", ' "b/'):
            start = 0
            while True:
                boundary = raw.find(marker, start)
                if boundary < 0:
                    break
                if len(raw_pairs) >= active_rules().max_diff_path_candidates:
                    raise SecurityError("unified diff file boundary has too many candidate paths")
                raw_pairs.append((raw[:boundary], raw[boundary + 1 :]))
                start = boundary + 1
    candidates: list[tuple[str, str]] = []
    errors: list[SecurityError] = []
    for old_raw, new_raw in raw_pairs:
        try:
            old_atom = _decode_git_path_atom(old_raw)
            new_atom = _decode_git_path_atom(new_raw)
            candidate = (
                _diff_prefixed_path(
                    old_atom, "a/", repository_root, verify_live_diff_text=verify_live_diff_text
                ),
                _diff_prefixed_path(
                    new_atom, "b/", repository_root, verify_live_diff_text=verify_live_diff_text
                ),
            )
        except SecurityError as exc:
            errors.append(exc)
            continue
        if candidate not in candidates:
            candidates.append(candidate)
    if not candidates:
        if len(raw_pairs) == 1 and errors:
            raise errors[0]
        for error in errors:
            if str(error) == YAML_CONTENT_REFUSED:
                raise error
        raise SecurityError("unified diff file boundary paths are invalid")
    return tuple(candidates)


def _diff_side_path(
    raw: str,
    prefix: str,
    repository_root: Path | None,
    *,
    verify_live_diff_text: bool = True,
) -> str | None:
    decoded = _parse_single_git_path_atom(raw, allow_trailing_tab=True)
    if decoded == "/dev/null":
        return None
    return _diff_prefixed_path(
        decoded, prefix, repository_root, verify_live_diff_text=verify_live_diff_text
    )


def _diff_metadata_path(
    raw: str,
    repository_root: Path | None,
    *,
    verify_live_diff_text: bool = True,
) -> str:
    relative = _parse_single_git_path_atom(raw, allow_trailing_tab=False)
    _classify_diff_scan_mode(relative, repository_root, verify_live_diff_text=verify_live_diff_text)
    return relative


def _diff_mode(
    old_path: str | None,
    new_path: str | None,
    repository_root: Path | None,
    *,
    verify_live_diff_text: bool = True,
) -> ScanMode:
    if old_path is None and new_path is None:
        raise SecurityError("unified diff has no file path")
    old_mode = (
        _classify_diff_scan_mode(
            old_path, repository_root, verify_live_diff_text=verify_live_diff_text
        )
        if old_path is not None
        else None
    )
    new_mode = (
        _classify_diff_scan_mode(
            new_path, repository_root, verify_live_diff_text=verify_live_diff_text
        )
        if new_path is not None
        else None
    )
    if old_mode is not None and new_mode is not None and old_mode is not new_mode:
        raise SecurityError("unified diff old and new path modes conflict")
    return old_mode or new_mode  # type: ignore[return-value]


def _select_diff_header_paths(
    candidates: tuple[tuple[str, str], ...],
    expected: tuple[str, str] | None,
) -> tuple[str, str]:
    matches = (
        [candidate for candidate in candidates if candidate == expected]
        if expected is not None
        else [candidate for candidate in candidates if candidate[0] == candidate[1]]
    )
    if len(matches) != 1:
        raise SecurityError("unified diff file boundary paths are ambiguous or inconsistent")
    return matches[0]


def _resolve_diff_section_paths(
    candidates: tuple[tuple[str, str], ...],
    *,
    saw_old_header: bool,
    old_side: str | None,
    saw_new_header: bool,
    new_side: str | None,
    metadata_pair: tuple[str, str] | None,
    new_file: bool,
    deleted_file: bool,
) -> tuple[tuple[str, str], tuple[str | None, str | None]]:
    if saw_old_header is not saw_new_header:
        raise SecurityError("unified diff has incomplete file side headers")
    if new_file and deleted_file:
        raise SecurityError("unified diff has conflicting add/delete metadata")
    change: tuple[str | None, str | None] | None = None
    if saw_old_header and saw_new_header:
        if old_side is None and new_side is None:
            raise SecurityError("unified diff has no file path")
        change = (old_side, new_side)
    if metadata_pair is not None:
        if change is not None and change != metadata_pair:
            raise SecurityError("unified diff metadata paths conflict with file side headers")
        change = metadata_pair
    expected: tuple[str, str] | None = None
    if change is not None:
        old_path, new_path = change
        surviving = old_path or new_path
        if surviving is None:
            raise SecurityError("unified diff has no file path")
        expected = (old_path or surviving, new_path or surviving)
    selected = _select_diff_header_paths(candidates, expected)
    if change is None:
        if new_file:
            change = (None, selected[1])
        elif deleted_file:
            change = (selected[0], None)
        else:
            change = selected
    old_path, new_path = change
    if old_path is None:
        if not new_file or deleted_file or new_path is None or selected[0] != selected[1]:
            raise SecurityError("unified diff has invalid added-file path metadata")
    elif new_file:
        raise SecurityError("unified diff misuses added-file metadata")
    if new_path is None:
        if not deleted_file or new_file or selected[0] != selected[1]:
            raise SecurityError("unified diff has invalid deleted-file path metadata")
    elif deleted_file:
        raise SecurityError("unified diff misuses deleted-file metadata")
    return selected, change


def _parse_diff_range(raw: str, prefix: str) -> int:
    if not raw.startswith(prefix):
        raise SecurityError("unified diff hunk range is invalid")
    value = raw[1:]
    if "," in value:
        start, count = value.split(",", 1)
    else:
        start, count = value, "1"
    if not start.isdigit() or not count.isdigit():
        raise SecurityError("unified diff hunk range is invalid")
    if int(start) < 0 or int(count) < 0:
        raise SecurityError("unified diff hunk range is invalid")
    return int(count)


def _split_diff_hunk_header(line: str) -> tuple[int, int, str, str]:
    raw = _diff_line_text(line)
    if not raw.startswith("@@ "):
        raise SecurityError("unified diff hunk header is invalid")
    closing = raw.find(" @@", 3)
    if closing < 0:
        raise SecurityError("unified diff hunk header is incomplete")
    fields = raw[3:closing].split()
    if len(fields) != 2:
        raise SecurityError("unified diff hunk header ranges are invalid")
    return (
        _parse_diff_range(fields[0], "-"),
        _parse_diff_range(fields[1], "+"),
        raw[: closing + 3],
        raw[closing + 3 :],
    )


def _parse_diff_hunk_header(line: str) -> tuple[int, int]:
    old_count, new_count, _header_prefix, _trailing = _split_diff_hunk_header(line)
    return old_count, new_count


def _sanitize_diff_payload(
    payload: str,
    mode: ScanMode,
    counts: Counter[str],
    *,
    repository_root: Path | None,
    explicit_paths: tuple[Path, ...],
) -> list[str]:
    if not payload:
        return []
    sanitized = sanitize_text(
        payload,
        scan_mode=mode,
        repository_root=repository_root,
        explicit_paths=explicit_paths,
    )
    for category, count in sanitized.redactions.items():
        counts[category] += count
    return sanitized.text.splitlines(keepends=True)


def _validate_diff_control_line(line: str) -> None:
    rules = active_rules()
    if _contains_complete_private_key_block(line, rules):
        raise SecurityError("PEM credential boundary cannot be proven")
    fast = _fast_rules(rules)
    lowered = (
        line.lower()
        if (
            (fast.auth_ascii_guard is not None or fast.bearer_ascii_guard is not None)
            and line.isascii()
        )
        else None
    )
    if fast.auth_ascii_guard is None or lowered is None or fast.auth_ascii_guard in lowered:
        for match in rules.auth_header_re.finditer(line):
            if not _is_redacted_value(match.group("value"), rules):
                raise SecurityError("unified diff control line contains credential material")
    if (
        fast.bearer_ascii_guard is None or lowered is None or fast.bearer_ascii_guard in lowered
    ) and rules.bearer_re.search(line):
        raise SecurityError("unified diff control line contains credential material")
    for _category, pattern, _marker, guards in fast.pattern_entries:
        if guards is not None:
            for literal in guards:
                if literal in line:
                    break
            else:
                continue
        if pattern.search(line):
            raise SecurityError("unified diff control line contains credential material")


def _process_unified_diff(
    text: str,
    *,
    repository_root: Path | None,
    explicit_paths: tuple[Path, ...],
    sanitize_payload: bool,
    verify_live_diff_text: bool = True,
) -> tuple[SanitizedText, tuple[tuple[str | None, str | None], ...]]:
    if "\x00" in text:
        raise SecurityError("unified diff contains a forbidden NUL")
    if not text:
        return SanitizedText("", {}), ()
    lines = text.splitlines(keepends=True)
    output = list(lines)
    counts: Counter[str] = Counter()
    changes: list[tuple[str | None, str | None]] = []
    index = 0
    while index < len(lines):
        header = _diff_line_text(lines[index])
        _validate_diff_control_line(header)
        if not header.startswith("diff --git "):
            raise SecurityError("unified diff file boundary is invalid")
        candidates = _diff_git_path_candidates(
            header[len("diff --git ") :],
            repository_root,
            verify_live_diff_text=verify_live_diff_text,
        )
        index += 1
        saw_old_header = False
        old_side: str | None = None
        saw_new_header = False
        new_side: str | None = None
        saw_binary = False
        new_file = False
        deleted_file = False
        metadata_kind: str | None = None
        metadata_old: str | None = None
        metadata_new: str | None = None
        while index < len(lines) and not _diff_line_text(lines[index]).startswith("diff --git "):
            line = _diff_line_text(lines[index])
            if line.startswith("--- "):
                _validate_diff_control_line(line)
                if saw_old_header:
                    raise SecurityError("unified diff repeats its old file side header")
                old_side = _diff_side_path(
                    line[4:], "a/", repository_root, verify_live_diff_text=verify_live_diff_text
                )
                saw_old_header = True
                index += 1
                continue
            if line.startswith("+++ "):
                _validate_diff_control_line(line)
                if saw_new_header:
                    raise SecurityError("unified diff repeats its new file side header")
                new_side = _diff_side_path(
                    line[4:], "b/", repository_root, verify_live_diff_text=verify_live_diff_text
                )
                saw_new_header = True
                index += 1
                continue
            if line.startswith("@@ "):
                hunk_line = lines[index]
                old_count, new_count, header_prefix, trailing_context = _split_diff_hunk_header(
                    hunk_line
                )
                _validate_diff_control_line(header_prefix)
                if not (saw_old_header and saw_new_header):
                    raise SecurityError("unified diff hunk precedes its file paths")
                metadata_pair = (
                    (metadata_old, metadata_new)
                    if metadata_old is not None and metadata_new is not None
                    else None
                )
                _resolve_diff_section_paths(
                    candidates,
                    saw_old_header=saw_old_header,
                    old_side=old_side,
                    saw_new_header=saw_new_header,
                    new_side=new_side,
                    metadata_pair=metadata_pair,
                    new_file=new_file,
                    deleted_file=deleted_file,
                )
                mode = _diff_mode(
                    old_side, new_side, repository_root, verify_live_diff_text=verify_live_diff_text
                )
                if sanitize_payload and trailing_context:
                    sanitized_trailing = sanitize_text(
                        trailing_context,
                        scan_mode=ScanMode.PLAIN_TEXT,
                        repository_root=repository_root,
                        explicit_paths=explicit_paths,
                    )
                    if "\n" in sanitized_trailing.text or "\r" in sanitized_trailing.text:
                        raise SecurityError(
                            "credential sanitization changed unified diff line boundaries"
                        )
                    for category, count in sanitized_trailing.redactions.items():
                        counts[category] += count
                    line_ending = hunk_line[len(_diff_line_text(hunk_line)) :]
                    output[index] = header_prefix + sanitized_trailing.text + line_ending
                index += 1
                old_refs: list[int] = []
                new_refs: list[int] = []
                context_refs: list[int] = []
                old_payload: list[str] = []
                new_payload: list[str] = []
                previous_payload = False
                while len(old_refs) < old_count or len(new_refs) < new_count:
                    if index >= len(lines):
                        raise SecurityError("unified diff hunk is truncated")
                    payload_line = lines[index]
                    if payload_line.startswith("\\ No newline at end of file"):
                        if not previous_payload:
                            raise SecurityError("unified diff newline marker is misplaced")
                        index += 1
                        previous_payload = False
                        continue
                    if not payload_line or payload_line[0] not in " +-":
                        raise SecurityError("unified diff hunk payload is invalid")
                    prefix = payload_line[0]
                    payload = payload_line[1:]
                    if prefix in " -":
                        old_refs.append(index)
                        old_payload.append(payload)
                    if prefix in " +":
                        new_refs.append(index)
                        new_payload.append(payload)
                    if prefix == " ":
                        context_refs.append(index)
                    if len(old_refs) > old_count or len(new_refs) > new_count:
                        raise SecurityError("unified diff hunk line counts overflow")
                    previous_payload = True
                    index += 1
                if index < len(lines) and lines[index].startswith("\\ No newline at end of file"):
                    index += 1
                if sanitize_payload:
                    old_counts: Counter[str] = Counter()
                    new_counts: Counter[str] = Counter()
                    sanitized_old = _sanitize_diff_payload(
                        "".join(old_payload),
                        mode,
                        old_counts,
                        repository_root=repository_root,
                        explicit_paths=explicit_paths,
                    )
                    sanitized_new = _sanitize_diff_payload(
                        "".join(new_payload),
                        mode,
                        new_counts,
                        repository_root=repository_root,
                        explicit_paths=explicit_paths,
                    )
                    if len(sanitized_old) != len(old_refs) or len(sanitized_new) != len(new_refs):
                        raise SecurityError(
                            "credential sanitization changed unified diff line boundaries"
                        )
                    counts += old_counts + new_counts
                    if context_refs:
                        if len(old_refs) == len(context_refs):
                            counts -= old_counts
                        elif len(new_refs) == len(context_refs):
                            counts -= new_counts
                        else:
                            context_counts: Counter[str] = Counter()
                            _sanitize_diff_payload(
                                "".join(lines[ref][1:] for ref in context_refs),
                                mode,
                                context_counts,
                                repository_root=repository_root,
                                explicit_paths=explicit_paths,
                            )
                            counts -= context_counts
                    replacements: dict[int, str] = {}
                    for line_index, payload in zip(old_refs, sanitized_old, strict=True):
                        replacements[line_index] = "-" + payload
                    for line_index, payload in zip(new_refs, sanitized_new, strict=True):
                        replacement = "+" + payload
                        if line_index in replacements:
                            if replacements[line_index][1:] != payload:
                                raise SecurityError(
                                    "unified diff context sanitization is inconsistent"
                                )
                            replacement = " " + payload
                        replacements[line_index] = replacement
                    for line_index in context_refs:
                        if line_index not in replacements:
                            raise SecurityError("unified diff context line was not reconstructed")
                    for line_index, replacement in replacements.items():
                        output[line_index] = replacement
                continue
            if line.startswith("Binary files ") and line.endswith(" differ"):
                _validate_diff_control_line(line)
                saw_binary = True
                index += 1
                continue
            metadata_prefixes = (
                "index ",
                "old mode ",
                "new mode ",
                "deleted file mode ",
                "new file mode ",
                "similarity index ",
                "dissimilarity index ",
                "rename from ",
                "rename to ",
                "copy from ",
                "copy to ",
            )
            if line.startswith(metadata_prefixes):
                _validate_diff_control_line(line)
                if line.startswith("new file mode "):
                    new_file = True
                elif line.startswith("deleted file mode "):
                    deleted_file = True
                if line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
                    prefix, kind, side = next(
                        (prefix, kind, side)
                        for prefix, kind, side in (
                            ("rename from ", "rename", "old"),
                            ("rename to ", "rename", "new"),
                            ("copy from ", "copy", "old"),
                            ("copy to ", "copy", "new"),
                        )
                        if line.startswith(prefix)
                    )
                    if metadata_kind is not None and metadata_kind != kind:
                        raise SecurityError("unified diff mixes rename and copy metadata")
                    metadata_kind = kind
                    relative = _diff_metadata_path(
                        line[len(prefix) :],
                        repository_root,
                        verify_live_diff_text=verify_live_diff_text,
                    )
                    if side == "old":
                        if metadata_old is not None:
                            raise SecurityError("unified diff repeats old rename or copy metadata")
                        metadata_old = relative
                    else:
                        if metadata_new is not None:
                            raise SecurityError("unified diff repeats new rename or copy metadata")
                        metadata_new = relative
                index += 1
                continue
            raise SecurityError("unified diff contains an unsupported file-section line")
        if saw_binary and (saw_old_header or saw_new_header):
            raise SecurityError("unified diff binary and text boundaries conflict")
        if (metadata_old is None) is not (metadata_new is None):
            raise SecurityError("unified diff has incomplete rename or copy metadata")
        metadata_pair = (
            (metadata_old, metadata_new)
            if metadata_old is not None and metadata_new is not None
            else None
        )
        selected, change = _resolve_diff_section_paths(
            candidates,
            saw_old_header=saw_old_header,
            old_side=old_side,
            saw_new_header=saw_new_header,
            new_side=new_side,
            metadata_pair=metadata_pair,
            new_file=new_file,
            deleted_file=deleted_file,
        )
        mode = _diff_mode(
            change[0], change[1], repository_root, verify_live_diff_text=verify_live_diff_text
        )
        if (
            _diff_mode(
                selected[0],
                selected[1],
                repository_root,
                verify_live_diff_text=verify_live_diff_text,
            )
            is not mode
        ):
            raise SecurityError("unified diff path modes conflict")
        changes.append(change)
    return (
        SanitizedText(
            "".join(output),
            dict(sorted((key, value) for key, value in counts.items() if value)),
        ),
        tuple(changes),
    )


def _sanitize_unified_diff(
    text: str,
    *,
    repository_root: Path | None,
    explicit_paths: tuple[Path, ...],
    verify_live_diff_text: bool = True,
) -> SanitizedText:
    sanitized, _changes = _process_unified_diff(
        text,
        repository_root=repository_root,
        explicit_paths=explicit_paths,
        sanitize_payload=True,
        verify_live_diff_text=verify_live_diff_text,
    )
    return sanitized


def unified_diff_path_changes(
    text: str,
    *,
    repository_root: Path | None,
    verify_live_diff_text: bool = True,
) -> tuple[tuple[str | None, str | None], ...]:
    _sanitized, changes = _process_unified_diff(
        text,
        repository_root=repository_root,
        explicit_paths=(),
        sanitize_payload=False,
        verify_live_diff_text=verify_live_diff_text,
    )
    return changes


def sanitize_text(
    text: str,
    *,
    scan_mode: ScanMode | None = None,
    repository_root: Path | None = None,
    explicit_paths: tuple[Path, ...] = (),
    verify_live_diff_text: bool = True,
) -> SanitizedText:
    """Redact deterministic credentials and filesystem absolute paths."""
    if not isinstance(scan_mode, ScanMode):
        raise SecurityError("a valid scan mode is required")
    if scan_mode is ScanMode.UNIFIED_DIFF:
        return _sanitize_unified_diff(
            text,
            repository_root=repository_root,
            explicit_paths=explicit_paths,
            verify_live_diff_text=verify_live_diff_text,
        )
    text = _normalize_leading_bom(text)
    if "\x00" in text:
        raise SecurityError("NUL byte in text")
    rules = active_rules()
    counts: Counter[str] = Counter()
    redacted = _redact_credentials(text, counts, rules)
    after_paths = _redact_absolute_paths(
        redacted,
        counts,
        repository_root=repository_root,
        explicit_paths=explicit_paths,
        rules=rules,
    )
    if after_paths != redacted:
        _assert_no_residual_credentials(after_paths, rules)
        redacted = after_paths
    return SanitizedText(
        redacted, dict(sorted((key, value) for key, value in counts.items() if value))
    )


def sanitize_json_value(
    value: object,
    *,
    scan_mode: ScanMode | None = None,
    scan_manifest: ScanModeManifest | None = None,
    repository_root: Path | None = None,
    explicit_paths: tuple[Path, ...] = (),
    max_depth: int | None = None,
    max_elements: int | None = None,
    verify_live_diff_text: bool = True,
) -> object:
    rules = active_rules()
    if max_depth is None:
        max_depth = rules.max_depth
    if max_elements is None:
        max_elements = rules.max_elements
    if max_depth < 0 or max_elements <= 0:
        raise SecurityError("invalid recursive sanitization limits")
    if (scan_mode is None) == (scan_manifest is None):
        raise SecurityError("exactly one scan mode source is required")
    if scan_mode is not None and not isinstance(scan_mode, ScanMode):
        raise SecurityError("a valid scan mode is required")
    if scan_manifest is not None and not isinstance(scan_manifest, ScanModeManifest):
        raise SecurityError("a valid scan mode manifest is required")
    elements = 0
    active_containers: set[int] = set()
    used_scan_paths: set[tuple[str | int, ...]] = set()

    def mode_for(path: tuple[str | int, ...]) -> ScanMode:
        if scan_mode is not None:
            return scan_mode
        assert scan_manifest is not None
        mode = scan_manifest.mode_for(path)
        used_scan_paths.add(path)
        return mode

    def consume() -> None:
        nonlocal elements
        elements += 1
        if elements > max_elements:
            raise SecurityError("artifact exceeds the recursive element limit")

    def walk(current: object, depth: int, path: tuple[str | int, ...]) -> object:
        consume()
        if depth > max_depth:
            raise SecurityError("artifact exceeds the recursive depth limit")
        if isinstance(current, str):
            return sanitize_text(
                current,
                scan_mode=mode_for(path),
                repository_root=repository_root,
                explicit_paths=explicit_paths,
                verify_live_diff_text=verify_live_diff_text,
            ).text
        if current is None or isinstance(current, (bool, int)):
            return current
        if isinstance(current, float):
            if not math.isfinite(current):
                raise SecurityError("artifact contains a non-finite float")
            return current
        if isinstance(current, (list, tuple)):
            identity = id(current)
            if identity in active_containers:
                raise SecurityError("artifact contains a recursive sequence")
            active_containers.add(identity)
            try:
                return [walk(item, depth + 1, (*path, index)) for index, item in enumerate(current)]
            finally:
                active_containers.remove(identity)
        if isinstance(current, dict):
            identity = id(current)
            if identity in active_containers:
                raise SecurityError("artifact contains a recursive mapping")
            active_containers.add(identity)
            normalized: dict[str, object] = {}
            try:
                for key, item in current.items():
                    consume()
                    if not isinstance(key, str):
                        raise SecurityError("artifact mapping keys must be strings")
                    safe_key = sanitize_text(
                        key,
                        scan_mode=ScanMode.PLAIN_TEXT,
                        repository_root=repository_root,
                        explicit_paths=explicit_paths,
                    ).text
                    if safe_key in normalized:
                        raise SecurityError("artifact mapping keys collide after sanitization")
                    normalized[safe_key] = walk(item, depth + 1, (*path, key))
            finally:
                active_containers.remove(identity)
            return normalized
        raise SecurityError("artifact contains an unsupported value type")

    normalized = walk(value, 0, ())
    if scan_manifest is not None:
        expected_paths = {binding.path for binding in scan_manifest.bindings}
        if used_scan_paths != expected_paths:
            raise SecurityError("scan mode manifest does not exactly cover text values")
    return normalized


def is_sensitive_repository_path(relative_path: str) -> bool:
    if not relative_path:
        return False
    if relative_path.startswith("/"):
        return True
    rules = active_rules()
    exact = rules.sensitive_exact_file_names
    prefixes = rules.sensitive_file_prefixes
    suffixes = rules.sensitive_file_suffixes
    yaml_re = rules.sensitive_yaml_name_re
    for part in relative_path.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            return True
        lowered = part.lower()
        if (
            lowered in exact
            or lowered.startswith(prefixes)
            or _component_suffix(lowered) in suffixes
            or yaml_re.fullmatch(lowered) is not None
        ):
            return True
    return False


def is_relevant_text_path(relative_path: str) -> bool:
    if is_sensitive_repository_path(relative_path):
        return False
    rules = active_rules()
    name = _fast_basename_from_raw(relative_path)
    return (
        _component_suffix(name).lower() in rules.allowed_text_suffixes
        or name.lower() in rules.allowed_extensionless_names
        or name == rules.attributes_file_name
    )


def has_supported_raster_image_suffix(relative_path: str) -> bool:
    """Return whether a path declares one of the fixed raster image types."""
    return (
        isinstance(relative_path, str)
        and bool(relative_path)
        and PurePosixPath(relative_path).suffix.lower() in active_rules().raster_image_media_types
    )


def raster_image_media_type(relative_path: str) -> str | None:
    """Return the declared raster type for one safe repository-relative path."""
    if (
        not isinstance(relative_path, str)
        or not relative_path
        or is_sensitive_repository_path(relative_path)
        or any(character in relative_path for character in ("\x00", "\r", "\n", "\ufeff"))
    ):
        return None
    path = PurePosixPath(relative_path)
    if path.is_absolute() or ".." in path.parts or path.as_posix() != relative_path:
        return None
    return active_rules().raster_image_media_types.get(path.suffix.lower())


def raster_image_magic_matches(media_type: str, prefix: bytes, byte_size: int) -> bool:
    """Validate only the fixed magic bytes required by the declared raster type."""
    if not isinstance(prefix, bytes) or byte_size < 0:
        return False
    if media_type == "image/jpeg":
        return byte_size >= 3 and prefix.startswith(b"\xff\xd8\xff")
    if media_type == "image/png":
        return byte_size >= 8 and prefix.startswith(b"\x89PNG\r\n\x1a\n")
    if media_type == "image/webp":
        return byte_size >= 12 and prefix.startswith(b"RIFF") and prefix[8:12] == b"WEBP"
    return False


def is_raster_image_evidence(
    relative_path: str,
    content: str,
    *,
    maximum_bytes: int,
) -> bool:
    """Validate the exact bounded text summary used for raster image evidence."""
    media_type = raster_image_media_type(relative_path)
    match = (
        active_rules().raster_image_evidence_re.fullmatch(content)
        if isinstance(content, str)
        else None
    )
    if (
        media_type is None
        or match is None
        or maximum_bytes < 0
        or match.group("media_type") != media_type
    ):
        return False
    byte_size = int(match.group("byte_size"))
    minimum = 12 if media_type == "image/webp" else 8 if media_type == "image/png" else 3
    return minimum <= byte_size <= maximum_bytes


def is_extensionless_text_candidate(relative_path: str) -> bool:
    """Return whether a path may use the bounded extensionless-text fallback."""
    if not isinstance(relative_path, str) or not relative_path:
        return False
    if is_yaml_content_path(relative_path) or is_sensitive_repository_path(relative_path):
        return False
    path = PurePosixPath(relative_path)
    return (
        not path.is_absolute()
        and ".." not in path.parts
        and path.as_posix() == relative_path
        and bool(path.parts)
        and "." not in path.name
        and not is_relevant_text_path(relative_path)
        and not any(character in relative_path for character in ("\x00", "\r", "\n", "\ufeff"))
    )
