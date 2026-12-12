"""Resolve private read-only inputs independently of the source and output tree."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path

SPEC_PATH = Path(__file__).resolve().with_name("aspect6_spec.json")
WORKSPACE = SPEC_PATH.parents[2]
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


def validate_language_table(spec: dict, table: dict) -> None:
    """Authenticate filenames and expected lengths before opening any UXC by name."""
    profile = {name: [rec["bytes"], rec["sha256"]] for name, rec in table.items()}
    serialized = json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()
    if len(table) != 68 or hashlib.sha256(serialized).hexdigest() != spec["string_baseline_table_sha256"]:
        raise ValueError("Unrecognized Gate 1 language filenames, sizes or hashes")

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
