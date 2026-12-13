"""Resolve private read-only inputs independently of the source and output tree."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path

SPEC_PATH = Path(__file__).resolve().with_name("aspect6_spec.json")
WORKSPACE = SPEC_PATH.parents[2]
VALID_PROFILES = ("dev_custom_looks_201", "stock_201", "custom_201")
# Pin names independently of a private manifest, which may be absent or untrusted.
STRING_UXC_NAMES = frozenset(
    f"string_{language}_{orientation}.uxc"
    for language in (
        "arabic brazilianportuguese bulgarian canadianfrench croatian czech danish dutch "
        "english finnish french german greek hindi hungarian indonesia italian japanese korean malay "
        "norwegian persian polish portuguese romanian russian simplifiedchinese spanish "
        "swedish thai traditionalchinese turkish ukrainian vietnamese"
    ).split()
    for orientation in ("horizontal", "vertical")
)
_OVERRIDE = {
    "live_baseline_dir": "ASPECT6_BASELINE_DIR",
    "official_extracted_dir": "ASPECT6_OFFICIAL_TARGETS",
    "arial_bold_font": "ASPECT6_ICON_FONT",
}


def load_spec(spec_path: Path = SPEC_PATH) -> dict:
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    data_root = WORKSPACE / os.environ.get("ASPECT6_DATA_ROOT", ".")
    for key, value in spec["paths"].items():
        if key == "workspace":
            spec["paths"][key] = str(WORKSPACE)
        else:
            override = os.environ.get(_OVERRIDE[key]) if key in _OVERRIDE else None
            spec["paths"][key] = str((data_root / (override or value)).resolve())
    return spec


def get_profile_config(spec: dict, profile: str | None = None) -> dict:
    if profile is None:
        profile = os.environ.get("ASPECT6_PROFILE") or spec.get("default_profile", VALID_PROFILES[0])
    if profile not in VALID_PROFILES:
        raise ValueError(f"Unknown Aspect6 profile: {profile!r}")
    if profile == "custom_201":
        # Stock is the comparison reference. Span counts must come from preflight.
        return {
            **spec["profiles"]["stock_201"],
            "strict_hash_match": False,
            "requires_custom_looks": False,
            "expected_ap_diff_spans": None,
            "expected_cp_diff_spans": None,
        }
    if profile == "dev_custom_looks_201" and "profiles" not in spec:
        return {
            "core_hashes": spec.get("live_baseline_hashes", {}),
            "string_baseline_table_sha256": spec["string_baseline_table_sha256"],
            "strict_hash_match": True,
        }
    return spec["profiles"][profile]


def language_table_sha256(table: dict) -> str:
    records = {name: [rec["bytes"], rec["sha256"]] for name, rec in table.items()}
    serialized = json.dumps(records, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(serialized).hexdigest()


def validate_language_table(spec: dict, table: dict, profile: str | None = None) -> None:
    """Authenticate names and metadata before opening any UXC by name."""
    config = get_profile_config(spec, profile)
    if not isinstance(table, dict) or len(table) != 68 or table.keys() != STRING_UXC_NAMES:
        raise ValueError("Unrecognized Gate 1 language filenames, sizes or hashes")
    for name, rec in table.items():
        if not (isinstance(rec, dict) and type(rec.get("bytes")) is int and rec["bytes"] > 0
                and isinstance(rec.get("sha256"), str) and re.fullmatch(r"[0-9a-fA-F]{64}", rec["sha256"])):
            raise ValueError(f"Invalid language file size or SHA-256: {name}")
    if (config.get("strict_hash_match", True)
            and language_table_sha256(table) != config["string_baseline_table_sha256"]):
        raise ValueError("Unrecognized Gate 1 language filenames, sizes or hashes")


def find_string_uxc_dir(baseline_dir: Path) -> Path:
    """Locate a complete, canonical bank without mixing layouts."""
    closest = set()
    # Match the resource builder's precedence if multiple complete banks exist.
    for directory in (baseline_dir / "uxc", baseline_dir, baseline_dir / "resources"):
        names = {path.name for path in directory.glob("string_*.uxc") if path.is_file()}
        if names == STRING_UXC_NAMES:
            return directory
        if len(names & STRING_UXC_NAMES) > len(closest & STRING_UXC_NAMES):
            closest = names
    missing, extra = sorted(STRING_UXC_NAMES - closest), sorted(closest - STRING_UXC_NAMES)
    raise ValueError(f"Expected 68 canonical string UXCs, missing={missing}, unexpected={extra}")


def check_output(path: Path, *, directory: bool = False) -> None:
    """Reject linked outputs before opening or publishing anything under them."""
    for parent in path.parents:
        if parent == WORKSPACE or parent == parent.parent:
            break
        if parent.is_symlink():
            raise ValueError(f"Symbolic link in output directory: {parent}")
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    valid = stat.S_ISDIR(metadata.st_mode) if directory else (
        stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
    )
    if not valid:
        raise ValueError(f"Output is linked or has an unexpected type: {path}")


def write_output(path: Path, data: str | bytes) -> None:
    """Publish a finished inode without truncating an existing output or its aliases."""
    check_output(path)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".writing-")
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data.encode("utf-8") if isinstance(data, str) else data)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)
