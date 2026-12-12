"""Wire format, immutable input pin and byte ledger for the OFFLINE Aspect6 v2 transaction."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import zlib

import ard_tool as at

DOMAIN = b"Aspect6-offline-transaction-v2\0"
ENDPOINT_DOMAIN = b"Aspect6-endpoints-v2\0"
FILES = 73
STATE = struct.Struct("<8s6I32sI")
STATE_MAGIC = b"A6TXS002"
REQ_MAGIC = b"A6TXQ002"
QUEUED, APPLYING, READY, TRIAL, RECOVERING, ROLLED_BACK, HOLD, COMMITTED = range(1, 9)
PHASES = dict(enumerate(("queued", "applying", "ready", "trial", "recovering",
                         "rolled_back", "hold", "committed"), 1))
MODE = {ROLLED_BACK: at.MODE_ROLLED_BACK, HOLD: at.MODE_RECOVERY_REQUIRED}
PENDING = {QUEUED: 0, ROLLED_BACK: 0, COMMITTED: 0}
MARKER = b"ASPECT6_OFFLINE_SONY_QEMU_V2\n"
ABI_H = Path(__file__).resolve().parents[1] / "include/a7c2_guard_abi.h"


def _limit(name: str) -> int:
    import re
    return int(re.search(rf"^#define A6_TX_{name}\s+([0-9]+)u$", ABI_H.read_text(), re.M)[1])


def state_bytes(generation: str, phase: int, attempts=0, error=0) -> bytes:
    head = STATE.pack(STATE_MAGIC, 2, MODE.get(phase, at.MODE_FLASH_DELTA), phase,
                      PENDING.get(phase, 1), attempts, error & 0xffffffff,
                      bytes.fromhex(generation), 0)
    return head[:-4] + struct.pack("<I", zlib.crc32(head[:-4]))


def decode_state(data: bytes, generation: str) -> dict:
    magic, ver, mode, phase, pending, attempts, error, pin, crc = STATE.unpack(data)
    if (magic != STATE_MAGIC or ver != 2 or pin.hex() != generation or
            zlib.crc32(data[:-4]) != crc or phase not in PHASES or
            mode != MODE.get(phase, at.MODE_FLASH_DELTA) or
            pending != PENDING.get(phase, 1) or attempts > _limit("RETRIES")):
        raise ValueError("invalid v2 GuardState envelope")
    return dict(phase=PHASES[phase], mode=mode, boot_pending=pending,
                attempts=attempts, errno=struct.unpack("<i", struct.pack("<I", error))[0],
                generation=pin.hex(), crc32=f"{crc:08x}")


def endpoint_digest(entries: list[dict]) -> bytes:
    h = hashlib.sha256(ENDPOINT_DOMAIN)
    for e in entries:
        path = at.validate_target_path(e["target_path"])
        h.update(struct.pack("<H", len(path)) + path)
        h.update(struct.pack("<IQ", e["entry_flags"], e["orig_size"]) + e["orig_sha256"])
    return h.digest()


def describe(forward: bytes, reverse: bytes) -> dict:
    """Validate same targets, order, flags and the immutable wire identity."""
    fwd, rev = (at.parse_ard(raw)["files"] for raw in (forward, reverse))
    if len(fwd) != FILES or len(rev) != FILES:
        raise ValueError("Aspect6 transaction requires exactly 73 endpoints")
    sums = [0, 0]
    grows = [0, 0]
    rows = []
    for f, r in zip(fwd, rev, strict=True):
        t = f["target_path"]
        if (r["target_path"] != t or f["entry_flags"] != at.default_entry_flags(t)
                or r["entry_flags"] != f["entry_flags"] or not
                (t.startswith(("/usr/lib/", "/usr/share/app/")) or t in at.PRE_LINUX_REBOOT_TARGETS)):
            raise ValueError(f"Aspect6 endpoint/flag/order mismatch: {t}")
        a, b = r["orig_size"], f["orig_size"]
        if a <= 0 or b < a:
            raise ValueError(f"v2 permits same-size/growing forward files only: {t}")
        sums[0] += sum(len(c) for _, c in f["chunks"])
        sums[1] += sum(len(c) for _, c in r["chunks"])
        grows[0] += b - a
        rows.append({"target": t, "flags": f["entry_flags"], "before_size": a, "after_size": b,
                     "before_sha256": r["orig_sha256"].hex(), "after_sha256": f["orig_sha256"].hex()})
    before, after = endpoint_digest(rev), endpoint_digest(fwd)
    f_sha, r_sha = (hashlib.sha256(raw).digest() for raw in (forward, reverse))
    descriptor = (DOMAIN + struct.pack("<7I", FILES, len(forward), len(reverse), *sums, *grows)
                  + before + after + f_sha + r_sha)
    return dict(generation=hashlib.sha256(descriptor).hexdigest(), before_sha256=before.hex(),
                candidate_sha256=after.hex(), forward_sha256=f_sha.hex(), rollback_sha256=r_sha.hex(),
                forward_bytes=len(forward), rollback_bytes=len(reverse), forward_payload=sums[0],
                rollback_payload=sums[1], forward_growth=grows[0], rollback_growth=grows[1], targets=rows)


def ledger(tx: dict, *, worker: int | None = None, probe: int | None = None) -> dict:
    tool_limit = _limit("TOOL_LIMIT")
    retries, state_writes = _limit("RETRIES"), _limit("STATE_WRITES")
    if any(n is not None and not 0 < n <= tool_limit for n in (worker, probe)):
        raise ValueError("worker/probe ELF exceeds staging cap")
    f, r = tx["forward_bytes"], tx["rollback_bytes"]
    components = {
        "worker_stage": tool_limit if worker is None else worker,
        "probe_stage": tool_limit if probe is None else probe,
        "request": len(REQ_MAGIC) + 32,
        "report_and_control_console": _limit("CONSOLE_LIMIT"),
        "persistent_log": 0,
        "forward_staged": f, "rollback_staged": r,
        "forward_durable": f, "rollback_durable": r,
        "state_records": state_writes * STATE.size,
        "forward_target_payload": tx["forward_payload"],
        "forward_length_growth_allowance": tx["forward_growth"],
        "rollback_target_payload_including_retry": retries * tx["rollback_payload"],
        "rollback_length_growth_allowance_including_retry": retries * tx["rollback_growth"],
    }
    total, limit = sum(components.values()), _limit("LIMIT")
    if not total < limit:
        raise ValueError(f"logical write bound {total} is not < {limit}")
    return dict(bytes_by_component=components, upper_bytes=total, exclusive_limit=limit,
                headroom_bytes=limit - total, rollback_attempts=retries,
                maximum_state_writes=state_writes, state_record_bytes=STATE.size,
                staged_tool_cap_bytes=tool_limit,
                filesystem_metadata_and_physical_amplification="not measured")


def pinned_header(tx: dict) -> str:
    hexbytes = lambda s: "{" + ",".join("0x" + s[i:i + 2] for i in range(0, len(s), 2)) + "}"
    fields = ("forward_bytes", "rollback_bytes", "forward_payload", "rollback_payload",
              "forward_growth", "rollback_growth")
    lines = [f"#define TX_{f.upper()} {tx[f]}u" for f in fields]
    for field in ("generation", "forward_sha256", "rollback_sha256"):
        lines.append(f"static const uint8_t tx_{field}[32] = {hexbytes(tx[field])};")
    lines.append("static const TxEndpoint tx_endpoints[A6_TX_FILES] = {")
    for row in tx["targets"]:
        lines.append("  {" + ", ".join((json.dumps(row["target"]), str(row["flags"]),
                     str(row["before_size"]), str(row["after_size"]),
                     hexbytes(row["before_sha256"]), hexbytes(row["after_sha256"]))) + "},")
    lines.append("};")
    return "\n".join(lines) + "\n"
