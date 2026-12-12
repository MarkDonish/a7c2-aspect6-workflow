#!/usr/bin/env python3
"""Offline QEMU audit for A7C2 2.01 stock RO boot entries, consumer first-read timing, and BMF1 SD overlay."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any

PHASE1_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PHASE1_ROOT / "guard/tools"))
import ard_tool as at  # noqa: E402
import run_sony_kernel_qemu as rk  # noqa: E402

MANIFEST_PATH = PHASE1_ROOT / "aspect6/out/aspect6_master_manifest.json"
ASPECT_FS_DIR = PHASE1_ROOT / "aspect6/out/fs"
SHIM_ELF_PATH = PHASE1_ROOT / "guard/build/bootin_shim.elf"
M3_WORKER_PATH = PHASE1_ROOT / "guard/m3/build/m3_guard_worker.so"
ARD1_ROLLBACK_PATH = PHASE1_ROOT / "aspect6/out/rollback_aspect6_offline_v2.ard1"
NFLASHA7_PATH = PHASE1_ROOT / "extracted/fdat_tar/0700_part_image/dev/nflasha7"
M3_HOST_MANAGER_PATH = PHASE1_ROOT / "guard/m3/tools/m3_host_manager.py"
ASPECT6_BUILD_PATH = PHASE1_ROOT / "aspect6/integration/build_aspect6_all.py"
ASPECT6_SPEC_PATH = PHASE1_ROOT / "aspect6/config/aspect6_spec.json"
OUTPUT_DIR: Path

EXPECTED_BASELINE = {
    "bootin_shim.elf": {
        "path": SHIM_ELF_PATH,
        "size": 12456,
        "sha256": "c78019268b9e3e260d6e242021dea44f3a9b3e24986d59d30535690422069e46",
    },
    "m3_guard_worker.so": {
        "path": M3_WORKER_PATH,
        "size": 17248,
        "sha256": "8c5c102704b1d5671fffbf4df9a47aa5db3a34011743194fe48ca4a804fca9b3",
    },
    "rollback_aspect6_live_20261123.ard1": {
        "path": ARD1_ROLLBACK_PATH,
        "size": 15036,
        "sha256": "e567c60c7f339113e397f98ebf821e63a1a32847a71d0d9024c5f495cc1b2e63",
    },
}

GUEST_AUDIT_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/loop.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <unistd.h>

#include "sha256.h"

static void die(const char *msg) {
    perror(msg);
    exit(1);
}

static void attach_loop(const char *dev, const char *img, int ro) {
    int mode = ro ? O_RDONLY : O_RDWR;
    int bfd = open(img, mode);
    if (bfd < 0) die(img);
    int lfd = open(dev, mode);
    if (lfd < 0) die(dev);
    if (ioctl(lfd, LOOP_SET_FD, bfd) < 0) die("LOOP_SET_FD");
    if (ro) {
        struct loop_info64 li;
        memset(&li, 0, sizeof(li));
        if (ioctl(lfd, LOOP_GET_STATUS64, &li) == 0) {
            li.lo_flags |= LO_FLAGS_READ_ONLY;
            (void)ioctl(lfd, LOOP_SET_STATUS64, &li);
        }
    }
    close(lfd);
    close(bfd);
}

static void detach_loop(const char *dev) {
    int lfd = open(dev, O_RDONLY);
    if (lfd < 0) die(dev);
    if (ioctl(lfd, LOOP_CLR_FD, 0) < 0) die("LOOP_CLR_FD");
    close(lfd);
}

static void print_hex_fd(int fd) {
    static const char hx[] = "0123456789abcdef";
    uint8_t in[4096];
    char out[8192];
    ssize_t n;
    while ((n = read(fd, in, sizeof(in))) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            out[i * 2] = hx[in[i] >> 4];
            out[i * 2 + 1] = hx[in[i] & 15];
        }
        if (fwrite(out, 2, (size_t)n, stdout) != (size_t)n) die("fwrite");
    }
    if (n < 0) die("read");
    putchar('\n');
    fflush(stdout);
}

static void cmd_sha256(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "open %s: errno=%d\n", path, errno);
        exit(2);
    }
    static uint8_t buf[65536];
    Sha256Ctx ctx;
    sha256_init(&ctx);
    uint64_t total = 0;
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        sha256_update(&ctx, buf, (size_t)n);
        total += (uint64_t)n;
    }
    if (n < 0) die("read");
    close(fd);
    uint8_t digest[32];
    sha256_final(&ctx, digest);
    for (int i = 0; i < 32; i++) printf("%02x", digest[i]);
    printf(" %llu %s\n", (unsigned long long)total, path);
    fflush(stdout);
}

static void cmd_probe_ro(const char *target) {
    int fd = open(target, O_WRONLY | O_APPEND);
    int w_errno = (fd < 0) ? errno : 0;
    if (fd >= 0) close(fd);
    int mrc = mount(NULL, "/usr", NULL, MS_REMOUNT, NULL);
    int m_errno = (mrc < 0) ? errno : 0;
    printf("RO_PROBE open_errno=%d remount_rw_errno=%d\n", w_errno, m_errno);
    fflush(stdout);
}

static void cmd_argv(const char *pid_str) {
    char pbuf[128];
    snprintf(pbuf, sizeof(pbuf), "/proc/%s/cmdline", pid_str);
    int fd = open(pbuf, O_RDONLY);
    if (fd < 0) {
        printf("ARGV_ERR=%d\n", errno);
        return;
    }
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 0) {
        printf("ARGV_ERR=%d\n", errno);
        return;
    }
    printf("ARGV=");
    ssize_t i = 0;
    while (i < n) {
        printf("[%s]", buf + i);
        i += (ssize_t)strlen(buf + i) + 1;
        if (i < n) putchar(' ');
    }
    putchar('\n');
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[1], "attach") == 0) {
        attach_loop(argv[2], argv[3], strcmp(argv[4], "ro") == 0);
    } else if (argc == 3 && strcmp(argv[1], "detach") == 0) {
        detach_loop(argv[2]);
    } else if (argc == 3 && strcmp(argv[1], "hex") == 0) {
        int fd = open(argv[2], O_RDONLY);
        if (fd < 0) die(argv[2]);
        print_hex_fd(fd);
        close(fd);
    } else if (argc == 3 && strcmp(argv[1], "sha256") == 0) {
        cmd_sha256(argv[2]);
    } else if (argc == 3 && strcmp(argv[1], "probe-ro") == 0) {
        cmd_probe_ro(argv[2]);
    } else if (argc == 3 && strcmp(argv[1], "argv") == 0) {
        cmd_argv(argv[2]);
    } else {
        return 2;
    }
    return 0;
}
"""

MOCK_BOOTIN_REAL_SH = """#!/bin/busybox sh
echo "MOCK_BOOTIN_REAL_START args=[$*]"
echo "MOUNT_CHECK_IN_REAL_START"
while read -r dev mnt fs opts rest; do
    case "$mnt" in
        /usr|/tmp/a7c2_sd|/cp|/system|/setting) echo "REAL_MOUNT=$mnt|$fs|$opts";;
    esac
done < /proc/mounts
if [ -f /setting/a7c2_guard/state ]; then
    STATE_G1=$(/sbin/guest_audit hex /setting/a7c2_guard/state)
    echo "STATE_GROUP1_OVERLAY_READY=$STATE_G1"
fi
/sbin/guest_audit probe-ro /usr/lib/appFw.so

echo "CONSUMER_READ_START"
if [ -n "$CONSUMER_ORDER_LIST" ]; then
    for rec in $CONSUMER_ORDER_LIST; do
        tag="${rec%%:*}"
        tgt="${rec#*:}"
        if line=$(/sbin/guest_audit sha256 "$tgt" 2>/dev/null); then
            echo "CONSUMER_HASH=$tag|$line"
        else
            echo "CONSUMER_MISSING=$tag|$tgt"
        fi
    done
fi
echo "CONSUMER_READ_END"

if [ "${WAIT_WATCHDOG:-0}" = "1" ]; then
    grp1="${STATE_G1:-}"
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        if [ -f /setting/a7c2_guard/state ]; then
            cur=$(/sbin/guest_audit hex /setting/a7c2_guard/state)
            echo "POLL_STATE_$attempt=$cur"
            if [ "$attempt" -ge 3 ] && [ -n "$grp1" ] && [ "$cur" != "$grp1" ]; then
                break
            fi
        fi
        sleep 1
    done
fi
echo "MOCK_BOOTIN_REAL_DONE"
"""

COMMON_SHELL_PREAMBLE = """#!/bin/busybox sh
set -u
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mknod /dev/zero c 1 5
for i in 0 1 2 3 4 5; do mknod /dev/loop$i b 7 $i; done
echo "AUDIT_KERNEL=$(/bin/busybox uname -r)"

disk_unpack() {
    name=$1
    idx=$2
    mode=$3
    /bin/busybox gzip -dc /extra/${name}.gz > /tmp/${name}.raw
    /sbin/guest_audit attach /dev/loop$idx /tmp/${name}.raw "$mode"
}

sha_raw() {
    /sbin/guest_audit sha256 "/tmp/$1.raw"
}
"""


def compile_guest_audit(work_dir: Path) -> bytes:
    src = work_dir / "guest_audit.c"
    out = work_dir / "guest_audit"
    src.write_text(GUEST_AUDIT_C, encoding="utf-8")
    cmd = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-musl",
        "-Os", "-Wall", "-Wextra", "-Werror", "-static",
        "-I", str(PHASE1_ROOT / "guard/src"),
        str(src), "-o", str(out),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"guest_audit compile failed:\n{res.stdout}\n{res.stderr}")
    return out.read_bytes()


def verify_preflight() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    artifacts: dict[str, Any] = {}
    for name, spec in EXPECTED_BASELINE.items():
        data = spec["path"].read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        assert len(data) == spec["size"], f"{name} size mismatch: {len(data)}"
        assert sha == spec["sha256"], f"{name} sha256 mismatch: {sha}"
        artifacts[name] = {"path": str(spec["path"]), "size": len(data), "sha256": sha}

    m3_txt = M3_HOST_MANAGER_PATH.read_text(encoding="utf-8")
    a6_build_txt = ASPECT6_BUILD_PATH.read_text(encoding="utf-8")
    a6_spec = json.loads(ASPECT6_SPEC_PATH.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    locks = {
        "M3_LIVE_DEVICE_ENABLED": ("M3_LIVE_DEVICE_ENABLED = False" in m3_txt),
        "ASPECT6_LIVE_DEVICE_ENABLED": ("ASPECT6_LIVE_DEVICE_ENABLED = False" in a6_build_txt),
        "spec_live_device_enabled_false": (a6_spec.get("live_device_enabled") is False),
        "manifest_live_device_enabled_false": (manifest.get("live_device_enabled") is False),
    }
    assert all(locks.values()), f"Safety lock check failed: {locks}"

    files = manifest["files"]
    assert len(files) == 73, f"Expected 73 files, got {len(files)}"
    for rec in files:
        rel = rec["target"].lstrip("/")
        fpath = ASPECT_FS_DIR / rel
        data = fpath.read_bytes()
        assert len(data) == rec["patched_size"], f"{rel} size mismatch"
        assert hashlib.sha256(data).hexdigest() == rec["patched_sha256"], f"{rel} sha mismatch"
        assert hashlib.md5(data).hexdigest() == rec["patched_md5"], f"{rel} md5 mismatch"

    return {
        "artifacts": artifacts,
        "offline_locks": locks,
        "manifest_file_count": len(files),
        "manifest_all_73_verified": True,
    }, files


def consumer_stage_for_target(target: str) -> str:
    if target == "/cp/cpapp-b.bin":
        return "01_CP_PRE_LINUX"
    if target == "/system/av-cam.bin":
        return "02_AVCAM_PRE_LINUX"
    if target == "/usr/lib/libmpr.so":
        return "03_MPR_IMDB_85"
    if target == "/usr/lib/appFw.so":
        return "04_AP_IMDB_151"
    if target == "/usr/share/app/image_00_32_IPSX.uxc":
        return "05_UI_IMAGE"
    if target.startswith("/usr/share/app/string_"):
        return "06_UI_STRING"
    raise ValueError(f"Unexpected target: {target}")


def lower_placeholder(target: str) -> bytes:
    return f"LOWER_PLACEHOLDER:{target}\n".encode("utf-8")


def ordered_consumer_records(manifest_files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rank = {
        "01_CP_PRE_LINUX": 1,
        "02_AVCAM_PRE_LINUX": 2,
        "03_MPR_IMDB_85": 3,
        "04_AP_IMDB_151": 4,
        "05_UI_IMAGE": 5,
        "06_UI_STRING": 6,
    }
    enriched = []
    for rec in manifest_files:
        stage = consumer_stage_for_target(rec["target"])
        low = lower_placeholder(rec["target"])
        enriched.append({
            **rec,
            "stage": stage,
            "lower_bytes": low,
            "lower_sha256": hashlib.sha256(low).hexdigest(),
            "lower_size": len(low),
        })
    enriched.sort(key=lambda r: (rank[r["stage"]], r["target"]))
    return enriched


def parse_marker_value(log: str, prefix: str) -> str:
    matches = re.findall(rf"^{re.escape(prefix)}=(.*)$", log, re.M)
    assert matches, f"Missing marker {prefix} in log"
    return matches[-1].strip()


def run_qemu_and_save(
    label: str,
    init_script: str,
    extra_files: list[tuple[str, bytes, int]],
    timeout_sec: int = 180,
) -> tuple[rk.QemuBootResult, Path]:
    print(f"[QEMU] Running {label} ...", flush=True)
    res = rk.boot_sony_kernel(
        init_script,
        extra_files=extra_files,
        include_shim=False,
        timeout_sec=timeout_sec,
        extra_bootargs="loglevel=5",
    )
    log_path = OUTPUT_DIR / f"{label}_serial.log"
    log_path.write_text(res.log, encoding="utf-8")
    assert not res.timed_out, f"{label} timed out! See {log_path}"
    assert res.saw_power_down, f"{label} did not reach poweroff! See {log_path}"
    assert "AUDIT_KERNEL=4.9.337-scel+" in res.log, f"{label} wrong kernel! See {log_path}"
    return res, log_path


def run_scenario_01_stock_console(guest_audit: bytes) -> dict[str, Any]:
    shell = COMMON_SHELL_PREAMBLE + """
mkdir -p /etc /tmp /sbin /var
/bin/busybox ln -sf /bin/busybox /sbin/getty
mount -t devtmpfs devtmpfs /dev
echo "TTYNULL_DEV=$(ls -l /dev/ttynull0 2>&1)"
echo "TTYNULL_SPEED=$(/bin/busybox stty speed -F /dev/ttynull0 2>&1)"

cat > /etc/profile << 'EOF'
echo "PROFILE_MARKER_EXECUTED"
touch /tmp/profile_hit
EOF

rm -f /tmp/profile_hit
/sbin/getty -n -L -l /bin/ash 38400 /dev/ttynull0 linux &
GPID=$!
sleep 1
APID=""
for d in /proc/[0-9]*; do
    pid=${d#/proc/}
    [ "$pid" -le 2 ] && continue
    comm=$(cat "$d/comm" 2>/dev/null || true)
    if [ "$comm" = "ash" ] || [ "$comm" = "sh" ]; then
        echo "PROC_MATCH=$pid|$comm|$("/sbin/guest_audit" argv "$pid")"
        APID=$pid
    fi
done
if [ -e /tmp/profile_hit ]; then
    echo "STOCK_PROFILE_RESULT=HIT"
else
    echo "STOCK_PROFILE_RESULT=NO_HIT"
fi
[ -n "$APID" ] && /bin/busybox kill "$APID" 2>/dev/null || true
/bin/busybox kill "$GPID" 2>/dev/null || true

rm -f /tmp/profile_hit
/bin/ash --login < /dev/null
if [ -e /tmp/profile_hit ]; then
    echo "CONTROL_LOGIN_PROFILE_RESULT=HIT"
else
    echo "CONTROL_LOGIN_PROFILE_RESULT=NO_HIT"
fi
echo "SCENARIO_01_DONE"
poweroff -f
"""
    # Avoid using 'tr' inside script since BusyBox lacks tr
    shell = shell.replace("tr '\\0' ' '", "cat")
    extra = [("sbin/guest_audit", guest_audit, 0o755)]
    res, log_path = run_qemu_and_save("01_stock_setup_console_ttynull0", shell, extra, timeout_sec=45)
    assert "SCENARIO_01_DONE" in res.log
    ttynull_dev = parse_marker_value(res.log, "TTYNULL_DEV")
    ttynull_speed = parse_marker_value(res.log, "TTYNULL_SPEED")
    stock_res = parse_marker_value(res.log, "STOCK_PROFILE_RESULT")
    ctrl_res = parse_marker_value(res.log, "CONTROL_LOGIN_PROFILE_RESULT")
    proc_matches = re.findall(r"^PROC_MATCH=(.*)$", res.log, re.M)
    assert ttynull_speed == "38400", ttynull_speed
    assert stock_res == "NO_HIT", stock_res
    assert ctrl_res == "HIT", ctrl_res
    return {
        "serial_log": str(log_path),
        "ttynull_dev": ttynull_dev,
        "ttynull_speed": ttynull_speed,
        "proc_matches": proc_matches,
        "stock_getty_profile_result": stock_res,
        "manual_ash_login_control_result": ctrl_res,
    }


def prepare_base_images(
    guest_audit: bytes,
    records: list[dict[str, Any]],
) -> tuple[dict[str, bytes], dict[str, str], Path]:
    seed_usr_gz = gzip.compress(NFLASHA7_PATH.read_bytes(), compresslevel=1)
    shim_bytes = SHIM_ELF_PATH.read_bytes()
    mock_real_bytes = MOCK_BOOTIN_REAL_SH.encode("utf-8")

    # Populate all 73 lower placeholder targets across /usr, /cp, /system
    write_lower_cmds = []
    for rec in records:
        tgt = rec["target"]
        if tgt.startswith("/usr/"):
            p = "/mnt_usr/" + tgt[len("/usr/"):]
        else:
            p = tgt
        parent = p.rsplit("/", 1)[0]
        write_lower_cmds.append(f'mkdir -p "{parent}" && printf "LOWER_PLACEHOLDER:%s\\n" "{tgt}" > "{p}"')

    shell = COMMON_SHELL_PREAMBLE + f"""
/bin/busybox gzip -dc /extra/seed_usr.gz > /tmp/usr_lower.raw
/sbin/guest_audit attach /dev/loop0 /tmp/usr_lower.raw rw
mkdir -p /mnt_usr
mount -t ext2 -o rw,sync /dev/loop0 /mnt_usr
mkdir -p /mnt_usr/bin /mnt_usr/lib /mnt_usr/share/app
cp /extra/shim_elf /mnt_usr/bin/bootin.elf
cp /extra/mock_real /mnt_usr/bin/bootin.real.elf
chmod 0555 /mnt_usr/bin/bootin.elf /mnt_usr/bin/bootin.real.elf

dd if=/dev/zero of=/tmp/cp_lower.raw bs=1M count=4
dd if=/dev/zero of=/tmp/system_lower.raw bs=1M count=4
dd if=/dev/zero of=/tmp/setting_seed.raw bs=1M count=4
/sbin/guest_audit attach /dev/loop1 /tmp/cp_lower.raw rw
/sbin/guest_audit attach /dev/loop2 /tmp/system_lower.raw rw
/sbin/guest_audit attach /dev/loop3 /tmp/setting_seed.raw rw
/sbin/mkdosfs /dev/loop1
/sbin/mkdosfs /dev/loop2
/sbin/mkdosfs /dev/loop3
mount -t vfat -o rw,sync /dev/loop1 /cp
mount -t vfat -o rw,sync /dev/loop2 /system
mount -t vfat -o rw,sync /dev/loop3 /setting
mkdir -p /setting/a7c2_guard/rollback

{chr(10).join(write_lower_cmds)}

sync
umount /mnt_usr
umount /cp
umount /system
umount /setting
/sbin/guest_audit detach /dev/loop0
/sbin/guest_audit detach /dev/loop1
/sbin/guest_audit detach /dev/loop2
/sbin/guest_audit detach /dev/loop3

for tag in usr_lower cp_lower system_lower setting_seed; do
    echo "HASH_${{tag}}=$(/sbin/guest_audit sha256 /tmp/${{tag}}.raw)"
    /bin/busybox gzip -1c /tmp/${{tag}}.raw > /tmp/${{tag}}.raw.gz
    printf 'IMG_%s=' "$tag"
    /sbin/guest_audit hex /tmp/${{tag}}.raw.gz
done
echo "BASE_PREP_DONE"
poweroff -f
"""
    extra = [
        ("sbin/guest_audit", guest_audit, 0o755),
        ("extra/seed_usr.gz", seed_usr_gz, 0o644),
        ("extra/shim_elf", shim_bytes, 0o755),
        ("extra/mock_real", mock_real_bytes, 0o755),
    ]
    res, log_path = run_qemu_and_save("00_prepare_base_images", shell, extra, timeout_sec=60)
    assert "BASE_PREP_DONE" in res.log

    raw_gz: dict[str, bytes] = {}
    sha256s: dict[str, str] = {}
    for tag in ("usr_lower", "cp_lower", "system_lower", "setting_seed"):
        gz_blob = bytes.fromhex(parse_marker_value(res.log, f"IMG_{tag}"))
        raw_bytes = gzip.decompress(gz_blob)
        expected_magic = b"\x53\xef" if tag == "usr_lower" else b"\x55\xaa"
        off = 1080 if tag == "usr_lower" else 510
        assert raw_bytes[off:off + 2] == expected_magic, f"{tag} magic check failed"
        sha = hashlib.sha256(raw_bytes).hexdigest()
        guest_sha_line = parse_marker_value(res.log, f"HASH_{tag}")
        assert guest_sha_line.startswith(sha + " "), (tag, guest_sha_line, sha)
        raw_gz[tag] = gz_blob
        sha256s[tag] = sha

    return raw_gz, sha256s, log_path


def build_bmf_and_sd_extra(
    work_dir: Path,
    records: list[dict[str, Any]],
    corrupt_target: str | None = None,
) -> tuple[bytes, list[tuple[str, bytes, int]]]:
    bmf_path = work_dir / ("bind_corrupt.bmf1" if corrupt_target else "bind_valid.bmf1")
    specs = []
    extra = []
    for rec in records:
        tgt = rec["target"]
        rel = tgt.lstrip("/")
        fpath = ASPECT_FS_DIR / rel
        data = fpath.read_bytes()
        specs.append(at.BmfInputSpec(rel, tgt, fpath))
        if corrupt_target == tgt:
            mutated = bytearray(data)
            mutated[min(128, len(mutated) - 1)] ^= 0x5A
            data = bytes(mutated)
        extra.append(("extra/sd_files/" + rel, data, 0o644))
    at.pack_bmf(specs, bmf_path)
    bmf_bytes = bmf_path.read_bytes()
    extra.append(("extra/bind.bmf1", bmf_bytes, 0o644))
    return bmf_bytes, extra


def decode_state_from_hex(hx: str) -> dict[str, Any]:
    st = at.GuardState.from_bytes(bytes.fromhex(hx))
    return asdict(st)


def parse_consumer_hashes(log: str) -> dict[str, dict[str, Any]]:
    out = {}
    for line in re.findall(r"^CONSUMER_HASH=(.*)$", log, re.M):
        stage, rest = line.split("|", 1)
        sha, sz_s, tgt = rest.strip().split(" ", 2)
        out[tgt] = {"stage": stage, "sha256": sha, "size": int(sz_s)}
    return out


def assert_hashes_match_expected(
    observed: dict[str, dict[str, Any]],
    records: list[dict[str, Any]],
    *,
    expect_patched: bool,
) -> dict[str, Any]:
    assert len(observed) == 73, f"Expected 73 consumer hashes, got {len(observed)}"
    by_stage: dict[str, int] = {}
    for rec in records:
        tgt = rec["target"]
        obs = observed[tgt]
        exp_sha = rec["patched_sha256"] if expect_patched else rec["lower_sha256"]
        exp_sz = rec["patched_size"] if expect_patched else rec["lower_size"]
        assert obs["sha256"] == exp_sha, f"{tgt} sha mismatch: got {obs['sha256']} != {exp_sha}"
        assert obs["size"] == exp_sz, f"{tgt} size mismatch: got {obs['size']} != {exp_sz}"
        by_stage[obs["stage"]] = by_stage.get(obs["stage"], 0) + 1
    return {"verified_files": len(observed), "by_stage": by_stage}


def run_bmf_scenario(
    label: str,
    guest_audit: bytes,
    records: list[dict[str, Any]],
    base_gz: dict[str, bytes],
    base_sha: dict[str, str],
    *,
    init_state_bytes: bytes | None,
    setting_gz_override: bytes | None = None,
    sd_mode: str,  # "valid", "corrupt_sha", "exfat", "none"
    sd_extra: list[tuple[str, bytes, int]] = (),
    wait_watchdog: bool = False,
    export_setting_gz: bool = False,
) -> tuple[dict[str, Any], bytes | None]:
    consumer_list_str = " ".join(f"{r['stage']}:{r['target']}" for r in records)
    copy_sd_cmds = []
    if sd_mode in ("valid", "corrupt_sha"):
        for r in records:
            rel = r["target"].lstrip("/")
            parent = f"/tmp/sd/a7c2_mod/{rel}".rsplit("/", 1)[0]
            copy_sd_cmds.append(f'mkdir -p "{parent}" && cp "/extra/sd_files/{rel}" "/tmp/sd/a7c2_mod/{rel}"')

    sd_setup_sh = ""
    if sd_mode in ("valid", "corrupt_sha"):
        sd_setup_sh = f"""
dd if=/dev/zero of=/tmp/sd.raw bs=1M count=192
/sbin/guest_audit attach /dev/loop5 /tmp/sd.raw rw
/sbin/mkdosfs /dev/loop5
mkdir -p /tmp/sd
mount -t vfat -o rw,sync /dev/loop5 /tmp/sd
mkdir -p /tmp/sd/a7c2_mod
cp /extra/bind.bmf1 /tmp/sd/a7c2_mod/bind.bmf1
{chr(10).join(copy_sd_cmds)}
sync
umount /tmp/sd
mknod /dev/mmca1 b 7 5
"""
    elif sd_mode == "exfat":
        sd_setup_sh = """
cp /extra/exfat_head /tmp/sd.raw
/bin/busybox dd if=/dev/zero of=/tmp/sd.raw bs=1M count=1 seek=4
/sbin/guest_audit attach /dev/loop5 /tmp/sd.raw ro
mknod /dev/mmca1 b 7 5
"""
    else:
        sd_setup_sh = "# No SD card (/dev/mmca1 intentionally absent)\n"

    setting_init_sh = ""
    if init_state_bytes is not None:
        setting_init_sh = """
mkdir -p /setting/a7c2_guard
cp /extra/init_state /setting/a7c2_guard/state
sync
"""

    shell = COMMON_SHELL_PREAMBLE + f"""
export CONSUMER_ORDER_LIST='{consumer_list_str}'
export WAIT_WATCHDOG='{"1" if wait_watchdog else "0"}'

disk_unpack usr_lower 0 ro
disk_unpack cp_lower 1 rw
disk_unpack system_lower 2 rw
disk_unpack setting_img 3 rw

echo "BEFORE_HASH_usr_lower=$(sha_raw usr_lower)"
echo "BEFORE_HASH_cp_lower=$(sha_raw cp_lower)"
echo "BEFORE_HASH_system_lower=$(sha_raw system_lower)"

mount -t ext2 -o ro,sync,noatime,nodiratime /dev/loop0 /usr
mount -t vfat -o rw,sync,noatime,nodiratime /dev/loop1 /cp
mount -t vfat -o rw,sync,noatime,nodiratime /dev/loop2 /system
mount -t vfat -o rw,sync,noatime,nodiratime /dev/loop3 /setting
{setting_init_sh}
echo "PRE_STATE_HEX=$(/sbin/guest_audit hex /setting/a7c2_guard/state)"

{sd_setup_sh}

/usr/bin/bootin.elf
echo "BOOTIN_SHIM_RETURNED=$?"
echo "POST_STATE_HEX=$(/sbin/guest_audit hex /setting/a7c2_guard/state)"

echo "MOUNT_CHECK_AFTER_BOOT"
while read -r dev mnt fs opts rest; do
    case "$mnt" in
        /usr|/tmp/a7c2_sd|/cp|/system|/setting) echo "AFTER_MOUNT=$mnt|$fs|$opts";;
    esac
done < /proc/mounts

for r in $CONSUMER_ORDER_LIST; do
    tgt="${{r#*:}}"
    umount "$tgt" 2>/dev/null || true
done
umount /tmp/a7c2_sd 2>/dev/null || true
umount /usr
umount /cp
umount /system
umount /setting
sync
/sbin/guest_audit detach /dev/loop0
/sbin/guest_audit detach /dev/loop1
/sbin/guest_audit detach /dev/loop2
/sbin/guest_audit detach /dev/loop3
[ -e /dev/mmca1 ] && /sbin/guest_audit detach /dev/loop5 || true

echo "AFTER_HASH_usr_lower=$(sha_raw usr_lower)"
echo "AFTER_HASH_cp_lower=$(sha_raw cp_lower)"
echo "AFTER_HASH_system_lower=$(sha_raw system_lower)"
{"gzip_export_setting=1" if export_setting_gz else "gzip_export_setting=0"}
if [ "$gzip_export_setting" = "1" ]; then
    /bin/busybox gzip -1c /tmp/setting_img.raw > /tmp/setting_after.gz
    printf 'EXPORT_SETTING_GZ='
    /sbin/guest_audit hex /tmp/setting_after.gz
fi
echo "SCENARIO_DONE_{label}"
poweroff -f
"""

    extra: list[tuple[str, bytes, int]] = [
        ("sbin/guest_audit", guest_audit, 0o755),
        ("extra/usr_lower.gz", base_gz["usr_lower"], 0o644),
        ("extra/cp_lower.gz", base_gz["cp_lower"], 0o644),
        ("extra/system_lower.gz", base_gz["system_lower"], 0o644),
        ("extra/setting_img.gz", setting_gz_override if setting_gz_override is not None else base_gz["setting_seed"], 0o644),
    ]
    if init_state_bytes is not None:
        extra.append(("extra/init_state", init_state_bytes, 0o644))
    if sd_mode == "exfat":
        hdr = bytearray(512)
        hdr[0:11] = b"\xeb\x76\x90EXFAT   "
        hdr[510:512] = b"\x55\xaa"
        extra.append(("extra/exfat_head", bytes(hdr), 0o644))
    extra.extend(sd_extra)

    res, log_path = run_qemu_and_save(label, shell, extra, timeout_sec=220)
    assert f"SCENARIO_DONE_{label}" in res.log

    pre_st = decode_state_from_hex(parse_marker_value(res.log, "PRE_STATE_HEX"))
    post_st = decode_state_from_hex(parse_marker_value(res.log, "POST_STATE_HEX"))
    group1_st = None
    if re.search(r"^STATE_GROUP1_OVERLAY_READY=", res.log, re.M):
        group1_st = decode_state_from_hex(parse_marker_value(res.log, "STATE_GROUP1_OVERLAY_READY"))

    ro_probe = parse_marker_value(res.log, "RO_PROBE open_errno")
    consumer_obs = parse_consumer_hashes(res.log)
    expect_patched = (sd_mode == "valid" and pre_st["boot_pending"] == 0)
    hash_summary = assert_hashes_match_expected(consumer_obs, records, expect_patched=expect_patched)

    lower_invariance = {}
    for tag in ("usr_lower", "cp_lower", "system_lower"):
        bef = parse_marker_value(res.log, f"BEFORE_HASH_{tag}").split()[0]
        aft = parse_marker_value(res.log, f"AFTER_HASH_{tag}").split()[0]
        assert bef == base_sha[tag] == aft, f"{tag} modified! before={bef} base={base_sha[tag]} after={aft}"
        lower_invariance[tag] = {"sha256": aft, "unchanged": True}

    exported_gz = None
    if export_setting_gz:
        exported_gz = bytes.fromhex(parse_marker_value(res.log, "EXPORT_SETTING_GZ"))

    real_mounts = re.findall(r"^REAL_MOUNT=(.*)$", res.log, re.M)
    after_mounts = re.findall(r"^AFTER_MOUNT=(.*)$", res.log, re.M)
    assert any(m.startswith("/usr|ext2|ro,") for m in real_mounts), real_mounts

    poll_states = []
    for hx in re.findall(r"^POLL_STATE_\d+=(.*)$", res.log, re.M):
        poll_states.append(decode_state_from_hex(hx))

    return {
        "serial_log": str(log_path),
        "pre_state": pre_st,
        "group1_overlay_ready_state": group1_st,
        "post_state": post_st,
        "ro_probe": ro_probe,
        "real_mounts": real_mounts,
        "after_mounts": after_mounts,
        "consumer_readback_summary": hash_summary,
        "expect_patched": expect_patched,
        "lower_image_sha256_invariance": lower_invariance,
        "watchdog_polls_count": len(poll_states),
    }, exported_gz


def main() -> int:
    """Historical audit for the original artifact generation."""
    if not __debug__:
        raise RuntimeError("Historical audit requires Python assertions; optimized mode is unsupported")
    global OUTPUT_DIR
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True, help="New local audit directory")
    args = parser.parse_args()
    preflight, manifest_files = verify_preflight()
    OUTPUT_DIR = args.output_dir
    OUTPUT_DIR.mkdir(mode=0o700, exist_ok=False)
    records = ordered_consumer_records(manifest_files)

    with tempfile.TemporaryDirectory(prefix="a7c2_ro_audit_") as td:
        td_path = Path(td)
        guest_audit = compile_guest_audit(td_path)
        valid_bmf, valid_sd_extra = build_bmf_and_sd_extra(td_path, records)
        _, corrupt_sd_extra = build_bmf_and_sd_extra(td_path, records, corrupt_target="/system/av-cam.bin")

        s01 = run_scenario_01_stock_console(guest_audit)
        base_gz, base_sha, prep_log = prepare_base_images(guest_audit, records)

        # Scenario 02: Boot #1 with real 73-file SD overlay + watchdog health_delay_sec=2
        s1_armed = at.GuardState(
            mode=at.MODE_SD_BIND,
            boot_pending=0,
            rollback_attempts=0,
            max_rollback_retry=2,
            flags=at.FLAG_WBI_DROP,
            health_delay_sec=2,
        ).to_bytes()
        s02, setting_after_boot1_gz = run_bmf_scenario(
            "02_bmf1_overlay_boot1_consumers",
            guest_audit,
            records,
            base_gz,
            base_sha,
            init_state_bytes=s1_armed,
            sd_mode="valid",
            sd_extra=valid_sd_extra,
            wait_watchdog=True,
            export_setting_gz=True,
        )
        assert s02["group1_overlay_ready_state"]["mode"] == at.MODE_SD_BIND
        assert s02["group1_overlay_ready_state"]["boot_pending"] == 1
        assert s02["group1_overlay_ready_state"]["last_event"] == at.EVENT_ARMED_SD_BIND
        assert s02["group1_overlay_ready_state"]["boot_count"] == 1
        assert s02["post_state"]["mode"] == at.MODE_SD_BIND
        assert s02["post_state"]["boot_pending"] == 0
        assert s02["post_state"]["last_event"] == at.EVENT_HEALTH_OK
        assert s02["post_state"]["boot_count"] == 1

        # Scenario 03: Repeated Boot #2 from exact persisted /setting image from Boot #1
        s03, _ = run_bmf_scenario(
            "03_bmf1_repeated_boot2",
            guest_audit,
            records,
            base_gz,
            base_sha,
            init_state_bytes=None,
            setting_gz_override=setting_after_boot1_gz,
            sd_mode="valid",
            sd_extra=valid_sd_extra,
            wait_watchdog=True,
        )
        assert s03["pre_state"]["boot_count"] == 1
        assert s03["pre_state"]["boot_pending"] == 0
        assert s03["group1_overlay_ready_state"]["boot_pending"] == 1
        assert s03["group1_overlay_ready_state"]["boot_count"] == 2
        assert s03["post_state"]["boot_pending"] == 0
        assert s03["post_state"]["last_event"] == at.EVENT_HEALTH_OK
        assert s03["post_state"]["boot_count"] == 2

        # Scenario 04a: Invalid media (EXFAT) -> zero-flash fail-open, 73 lower files
        s04a, _ = run_bmf_scenario(
            "04a_bmf1_invalid_media_exfat",
            guest_audit,
            records,
            base_gz,
            base_sha,
            init_state_bytes=s1_armed,
            sd_mode="exfat",
        )
        assert s04a["post_state"] == s04a["pre_state"]

        # Scenario 04b: Invalid media (corrupt SHA on 73rd entry) -> Pass-2 atomic reject, 0 partial binds
        s04b, _ = run_bmf_scenario(
            "04b_bmf1_invalid_media_corrupt_sha",
            guest_audit,
            records,
            base_gz,
            base_sha,
            init_state_bytes=s1_armed,
            sd_mode="corrupt_sha",
            sd_extra=corrupt_sd_extra,
        )
        assert s04b["post_state"] == s04b["pre_state"]

        # Scenario 05a: Crash rollback (boot_pending=1) + Readback Group 3 -> MODE_ROLLED_BACK, 73 lower files
        s_crash = at.GuardState(
            mode=at.MODE_SD_BIND,
            boot_pending=1,
            rollback_attempts=0,
            max_rollback_retry=2,
            flags=at.FLAG_WBI_DROP,
            health_delay_sec=2,
        ).to_bytes()
        s05a, _ = run_bmf_scenario(
            "05a_bmf1_crash_rollback",
            guest_audit,
            records,
            base_gz,
            base_sha,
            init_state_bytes=s_crash,
            sd_mode="valid",
            sd_extra=valid_sd_extra,
        )
        assert s05a["post_state"]["mode"] == at.MODE_ROLLED_BACK
        assert s05a["post_state"]["boot_pending"] == 0
        assert s05a["post_state"]["last_event"] == at.EVENT_SD_BIND_SKIPPED
        assert s05a["post_state"]["boot_count"] == 1

        # Scenario 05b: No card -> zero-flash fail-open, 73 lower files
        s05b, _ = run_bmf_scenario(
            "05b_bmf1_no_card",
            guest_audit,
            records,
            base_gz,
            base_sha,
            init_state_bytes=s1_armed,
            sd_mode="none",
        )
        assert s05b["post_state"] == s05b["pre_state"]

    summary = {
        "preflight": preflight,
        "bmf": {
            "entry_count": 73,
            "size_bytes": len(valid_bmf),
            "sha256": hashlib.sha256(valid_bmf).hexdigest(),
        },
        "base_prep_log": str(prep_log),
        "base_lower_images_sha256": base_sha,
        "scenarios": {
            "01_stock_setup_console_ttynull0": s01,
            "02_bmf1_overlay_boot1_consumers": s02,
            "03_bmf1_repeated_boot2": s03,
            "04a_bmf1_invalid_media_exfat": s04a,
            "04b_bmf1_invalid_media_corrupt_sha": s04b,
            "05a_bmf1_crash_rollback": s05a,
            "05b_bmf1_no_card": s05b,
        },
    }
    summary_path = OUTPUT_DIR / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[DONE] Audit summary written to {summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
