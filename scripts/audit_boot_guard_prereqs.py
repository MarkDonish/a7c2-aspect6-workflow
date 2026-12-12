#!/usr/bin/env python3
"""Offline read-only boot-chain & anti-brick prerequisites audit for A7C2 2.01.

Reuses FatReader and Ext2Reader from extract_targets.py to inspect partitions,
kernel/BusyBox capabilities, libIMDB stage order, and hardware rescue primitives,
persisting all verified facts to reports/anti_brick_prereqs.json.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import struct

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

from extract_targets import Ext2Reader, FatReader, OFFICIAL_PARTITIONS


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_ascii_strings(data: bytes, min_len: int = 4, max_len: int = 160) -> list[str]:
    pat = re.compile(rf"[\x20-\x7e]{{{min_len},{max_len}}}".encode("ascii"))
    return [m.group(0).decode("ascii", errors="ignore") for m in pat.finditer(data)]


def elf_needed(data: bytes) -> list[str]:
    elf = ELFFile(io.BytesIO(data))
    dyn = elf.get_section_by_name(".dynamic")
    if dyn is None:
        return []
    return [t.needed for t in dyn.iter_tags() if t.entry.d_tag == "DT_NEEDED"]


def elf_sym_names(data: bytes, section_name: str = ".symtab") -> list[str]:
    elf = ELFFile(io.BytesIO(data))
    sec = elf.get_section_by_name(section_name)
    if sec is None:
        return []
    return [s.name for s in sec.iter_symbols() if s.name]


def audit_fat_partition(fs: FatReader) -> tuple[dict, dict[str, dict]]:
    entries = fs.walk()
    free_clusters = sum(1 for cl in range(2, fs.clusters + 2) if fs.fat(cl) == 0)
    files_sum = sum(info["size"] for info in entries.values() if info["type"] != "dir")
    files_list = [
        {"path": p, "type": info["type"], "size": info["size"]}
        for p, info in sorted(entries.items())
    ]
    exact_free_bytes = free_clusters * fs.cluster_bytes
    summary = {
        "image_bytes": fs.image_size,
        "fs_bytes": fs.fs_bytes,
        "fat_bits": fs.bits,
        "sector_bytes": fs.sector,
        "sectors_per_cluster": fs.spc,
        "cluster_bytes": fs.cluster_bytes,
        "total_clusters": fs.clusters,
        "free_clusters": free_clusters,
        "exact_fat_free_bytes": exact_free_bytes,
        "exact_fat_free_mib": round(exact_free_bytes / (1024 * 1024), 2),
        "files_sum_bytes": files_sum,
        "files_sum_mib": round(files_sum / (1024 * 1024), 2),
        "approx_free_vs_image_bytes": fs.image_size - files_sum,
        "approx_free_vs_image_mib": round((fs.image_size - files_sum) / (1024 * 1024), 2),
        "entry_count": len(files_list),
        "entries": files_list,
    }
    return summary, entries


def read_ext2_superblock(fs: Ext2Reader) -> dict:
    sb = fs._pread(1024, 1024)
    inodes_cnt, blocks_cnt, r_blocks_cnt, free_blks, free_inos, _first, log_bs = struct.unpack_from("<7I", sb, 0)
    bsize = 1024 << log_bs
    return {
        "image_bytes": fs.image_size,
        "block_size": bsize,
        "blocks_count": blocks_cnt,
        "reserved_blocks_count": r_blocks_cnt,
        "free_blocks_count": free_blks,
        "free_bytes": free_blks * bsize,
        "free_mib": round(free_blks * bsize / (1024 * 1024), 2),
        "inodes_count": inodes_cnt,
        "free_inodes_count": free_inos,
    }


def parse_libimdb(imdb_bytes: bytes) -> dict:
    elf = ELFFile(io.BytesIO(imdb_bytes))
    segs = [
        (s["p_vaddr"], s["p_vaddr"] + s["p_filesz"], s["p_offset"])
        for s in elf.iter_segments()
        if s["p_type"] == "PT_LOAD"
    ]

    def va2off(va: int) -> int | None:
        for s, e, o in segs:
            if s <= va < e:
                return o + (va - s)
        return None

    def read_cstr(va: int) -> str | None:
        off = va2off(va)
        if off is None:
            return None
        end = imdb_bytes.find(b"\x00", off)
        return imdb_bytes[off:end].decode("ascii", errors="ignore")

    rela = elf.get_section_by_name(".rela.dyn")
    dynsym = elf.get_section_by_name(".dynsym")
    relmap = {}
    got_target_map = {}
    for r in rela.iter_relocations():
        r_off = r["r_offset"]
        r_add = r["r_addend"]
        r_sym = r["r_info_sym"]
        relmap[r_off] = r_add
        sym_val = dynsym.get_symbol(r_sym)["st_value"] if r_sym else 0
        got_target_map[r_off] = sym_val + r_add

    # Derive entry table VA directly from exported IMDB_get_entries()
    fn_va = None
    for s in dynsym.iter_symbols():
        if s.name == "IMDB_get_entries":
            fn_va = s["st_value"]
            break
    if not fn_va:
        raise RuntimeError("Missing IMDB_get_entries in libIMDB.so .dynsym")

    fn_off = va2off(fn_va)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = list(md.disasm(imdb_bytes[fn_off : fn_off + 24], fn_va))
    # Expect: adrp x0, #page ; ldr x0, [x0, #got_off] ; (optional add x0, x0, #imm) ; ret
    page = None
    got_slot = None
    add_imm = 0
    for ins in insns:
        if ins.mnemonic == "ret":
            break
        if ins.mnemonic == "adrp":
            page = int(ins.op_str.split("#")[-1], 16)
        elif ins.mnemonic == "ldr" and page is not None and "#" in ins.op_str:
            off_str = ins.op_str.split("#")[-1].rstrip("]")
            got_slot = page + int(off_str, 16)
        elif ins.mnemonic == "add" and "#" in ins.op_str:
            add_imm = int(ins.op_str.split("#")[-1], 16)

    if got_slot is None or got_slot not in got_target_map:
        raise RuntimeError(f"Failed to resolve GOT slot {got_slot!r} in IMDB_get_entries")
    va_base = got_target_map[got_slot] + add_imm

    target_indices = {38, 43, 44, 45, 46, 49, 66, 67, 68, 70, 79, 80, 85, 86, 87, 114, 145, 151, 163, 164, 165}
    selected = []
    total_entries = 0
    for idx in range(256):
        ent_va = va_base + idx * 0x48
        ent_off = va2off(ent_va)
        if ent_off is None:
            break
        etype, mask, target, mod_id, static_flag = struct.unpack_from("<IIIII", imdb_bytes, ent_off)
        if etype == 0x28:
            total_entries = idx
            break
        if idx in target_indices:
            strs = []
            for foff in range(0, 0x48, 8):
                if (ent_va + foff) in relmap:
                    s = read_cstr(relmap[ent_va + foff])
                    if s:
                        strs.append(s)
            selected.append({
                "index": idx,
                "va": hex(ent_va),
                "type": hex(etype),
                "mask": mask,
                "target": hex(target),
                "id": hex(mod_id),
                "static": static_flag,
                "strings": strs,
            })

    return {
        "table_va": hex(va_base),
        "table_file_off": hex(va2off(va_base)),
        "stride_bytes": 0x48,
        "total_entries": total_entries,
        "selected_entries": selected,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--partition-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    # 1. FAT partitions: nflasha3 (/system) & nflasha8 (/cp)
    with FatReader(args.partition_dir / "nflasha3", OFFICIAL_PARTITIONS["nflasha3"]) as fs3:
        nflasha3_meta, entries3 = audit_fat_partition(fs3)
        vmlinux = fs3.read_file(entries3["/vmlinux.bin"])
        initrd = fs3.read_file(entries3["/initrd.img"])

    with FatReader(args.partition_dir / "nflasha8", OFFICIAL_PARTITIONS["nflasha8"]) as fs8:
        nflasha8_meta, entries8 = audit_fat_partition(fs8)
        tomco_raw = fs8.read_file(entries8["/tomco.txt"])

    # 2. ext2 partitions: nflasha7 (/) & nflasha15 (/usr)
    with Ext2Reader(args.partition_dir / "nflasha7", OFFICIAL_PARTITIONS["nflasha7"]) as a7:
        nflasha7_sb = read_ext2_superblock(a7)
        w7 = a7.walk()
        bb = a7.read_file_bytes(a7.read_inode(w7["/bin/busybox"]["ino"]))
        init_txt = a7.read_file_bytes(a7.read_inode(w7["/sbin/init"]["ino"])).decode("utf-8", errors="replace")
        init2_txt = a7.read_file_bytes(a7.read_inode(w7["/sbin/init2"]["ino"])).decode("utf-8", errors="replace")

    tracked_a15 = {}
    tracked_paths = [
        "/bin/bootin.elf",
        "/bin/im.elf",
        "/bin/sen.elf",
        "/lib/libIMDB.so",
        "/lib/libsencore.so",
        "/lib/libJiritsu.so",
        "/bin/up.sh",
        "/bin/gpioctrl.elf",
    ]
    with Ext2Reader(args.partition_dir / "nflasha15", OFFICIAL_PARTITIONS["nflasha15"]) as a15:
        nflasha15_sb = read_ext2_superblock(a15)
        w15 = a15.walk()
        a15_blobs = {}
        for p in tracked_paths:
            info = w15[p]
            blob = a15.read_file_bytes(a15.read_inode(info["ino"]))
            a15_blobs[p] = blob
            tracked_a15["/usr" + p] = {
                "nflasha15_path": p,
                "size": len(blob),
                "sha256": sha256_bytes(blob),
            }
        kmod_blobs = {}
        for kp in ["/kmod/upm.ko", "/kmod/indctr.ko", "/kmod/input.ko", "/kmod/mmc_drv.ko", "/kmod/liro.ko", "/kmod/usbg_sen.ko"]:
            blob = a15.read_file_bytes(a15.read_inode(w15[kp]["ino"]))
            kmod_blobs[kp] = blob

    # 3. Kernel & initrd & BusyBox capability checks
    kernel_checks = {
        "vmlinux_bytes": len(vmlinux),
        "vmlinux_sha256": sha256_bytes(vmlinux),
        "ikcfg_embedded": b"IKCFG_ST" in vmlinux,
        "string_counts": {
            kw: vmlinux.count(kw.encode("ascii"))
            for kw in (
                "vfat", "ext2", "tmpfs", "squashfs",
                "overlayfs", "overlay", "exfat", "ext4",
                "softdog", "watchdog", "usb_gadget", "usb_otg", "kexec",
            )
        },
        "initrd_bytes": len(initrd),
        "initrd_sha256": sha256_bytes(initrd),
        "initrd_is_raw_ext2": len(initrd) > 1082 and initrd[1080:1082] == b"\x53\xef",
        "initrd_marker_counts": {
            kw: initrd.count(kw.encode("ascii"))
            for kw in ("init", "init2", "pivot_root")
        },
    }

    bb_applets = [
        kw for kw in (
            "mount", "umount", "dd", "cp", "mv", "rm", "md5sum", "sha256sum", "cmp", "stat",
            "sleep", "usleep", "timeout", "sync", "reboot", "poweroff", "pidof", "kill", "mknod",
            "insmod", "ash", "sh", "sed", "grep", "cut", "wc", "expr", "awk", "test",
        )
        if (b"\x00" + kw.encode("ascii") + b"\x00") in bb
    ]
    bb_mount_flags = [
        f for f in ("bind", "rbind", "remount", "move", "ro", "rw")
        if (b"\x00" + f.encode("ascii") + b"\x00") in bb
    ]
    busybox_checks = {
        "busybox_bytes": len(bb),
        "busybox_sha256": sha256_bytes(bb),
        "verified_applets": bb_applets,
        "missing_from_checked_set": [
            kw for kw in ("sha256sum", "timeout", "awk") if kw not in bb_applets
        ],
        "mount_flags_supported": bb_mount_flags,
    }

    # 4. Runtime loading & stage isolation proof
    im_blob = a15_blobs["/bin/im.elf"]
    im_strs = extract_ascii_strings(im_blob)
    im_avcam_strs = [s for s in im_strs if "av-cam.bin" in s]

    bootin_strs = extract_ascii_strings(a15_blobs["/bin/bootin.elf"])
    bootin_cli_strs = [
        s for s in bootin_strs
        if any(k in s for k in ("bootin.elf {", "dmode=", "tmode", "preload", "/usr/bin/im.elf", "/usr/lib/libjemalloc.so", "/usr/tool/lib"))
    ]

    imdb_parsed = parse_libimdb(a15_blobs["/lib/libIMDB.so"])

    sencore_blob = a15_blobs["/lib/libsencore.so"]
    sen_blob = a15_blobs["/bin/sen.elf"]
    sencore_needed = elf_needed(sencore_blob)
    sen_needed = elf_needed(sen_blob)
    sencore_strs = extract_ascii_strings(sencore_blob)
    sen_isolation = {
        "libsencore_needed": sencore_needed,
        "libsencore_depends_on_appFw": "appFw.so" in sencore_needed,
        "sen_elf_needed": sen_needed,
        "sen_elf_depends_on_appFw": "appFw.so" in sen_needed,
        "libsencore_key_strings": [
            s for s in dict.fromkeys(sencore_strs)
            if any(k in s for k in ("senser_usb_mode_start", "senser_normal_mode_start", "/setting/sen/smode", "/var/.sen/", "/dev/nflasha"))
        ],
    }

    tomco_text = tomco_raw.decode("ascii", errors="replace")
    tomco_kv = {
        ln.split("=", 1)[0]: ln.split("=", 1)[1]
        for ln in tomco_text.splitlines()
        if "=" in ln
    }

    # 5. Hardware LED, boot-factor & updater primitives
    def matched_unique(strs: list[str], kws: tuple[str, ...]) -> list[str]:
        return [s for s in dict.fromkeys(strs) if any(k in s for k in kws)]

    upm_strs = matched_unique(
        extract_ascii_strings(kmod_blobs["/kmod/upm.ko"]),
        ("upm_bootmode", "BF_KEY_PLAY", "BF_KEY_POWER", "BF_KEY_USB_CONNECT", "gpio_get_data_bit"),
    )
    indctr_syms = [
        s for s in elf_sym_names(kmod_blobs["/kmod/indctr.ko"])
        if any(k in s for k in ("indR_", "gpio_", "indctr", "udif_"))
    ]
    indctr_strs = matched_unique(
        extract_ascii_strings(kmod_blobs["/kmod/indctr.ko"]),
        ("indR_set_indctr", "indR_read_indctr", "gpio_set_data_bit", "udif_indctr"),
    )
    input_strs = matched_unique(
        extract_ascii_strings(kmod_blobs["/kmod/input.ko"]),
        ("gpio_get_data_bit", "proc gpio mode", "usage [", "getkey_gpio"),
    )
    gpioctrl_blob = a15_blobs["/bin/gpioctrl.elf"]
    gpioctrl_info = {
        "needed": elf_needed(gpioctrl_blob),
        "key_strings": matched_unique(
            extract_ascii_strings(gpioctrl_blob),
            ("/dev/mem", "gpioctrl.c", "gpio set high", "gpio set low", "gpio input"),
        ),
    }

    up_sh_text = a15_blobs["/bin/up.sh"].decode("utf-8", errors="replace")
    up_sh_modes = [
        ln.strip() for ln in up_sh_text.splitlines()
        if any(k in ln for k in ("mode5", "mode6", "mode3", "ud_send_lsi.elf", "func_verskip", "func_mscrypt", "MS Crypt", "Version Skip"))
    ]

    init2_bootin_lines = [
        f"L{idx}: {ln}"
        for idx, ln in enumerate(init2_txt.splitlines(), 1)
        if any(k in ln for k in ("MODE_FILE", "SEN_FILE", "insmod_drv2", "setup_senser", "bootin.elf"))
    ]

    report = {
        "audit_scope": "Sony A7C II (ILCE-7CM2 2.01) offline read-only boot-chain & anti-brick prerequisites",
        "partitions": {
            "nflasha3_system": nflasha3_meta,
            "nflasha8_cp": nflasha8_meta,
            "nflasha7_root_ext2": nflasha7_sb,
            "nflasha15_usr_ext2": {
                **nflasha15_sb,
                "tracked_binaries": tracked_a15,
            },
        },
        "kernel_and_initrd": kernel_checks,
        "busybox": busybox_checks,
        "runtime_loading_and_isolation": {
            "init2_bootin_lines": init2_bootin_lines,
            "im_elf_avcam_load_strings": im_avcam_strs,
            "bootin_elf_cli_strings": bootin_cli_strs,
            "libIMDB": imdb_parsed,
            "senser_isolation": sen_isolation,
            "tomco_txt": {
                "raw_bytes": len(tomco_raw),
                "sha256": sha256_bytes(tomco_raw),
                "parsed_kv": tomco_kv,
                "raw_text": tomco_text,
            },
        },
        "hardware_led_boot_factor_and_updater": {
            "upm_ko_strings": upm_strs,
            "indctr_ko_symbols": indctr_syms,
            "indctr_ko_strings": indctr_strs,
            "input_ko_strings": input_strs,
            "gpioctrl_elf": gpioctrl_info,
            "up_sh_key_lines": up_sh_modes,
        },
    }

    with args.output.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2, ensure_ascii=False)
        output.write("\n")
    print(f"[OK] nflasha3 exact free: {nflasha3_meta['exact_fat_free_mib']} MiB, nflasha8 exact free: {nflasha8_meta['exact_fat_free_mib']} MiB")
    print(f"[OK] nflasha7 free: {nflasha7_sb['free_mib']} MiB, nflasha15 free: {nflasha15_sb['free_mib']} MiB")
    print(f"[OK] libIMDB table VA={imdb_parsed['table_va']}, entries={imdb_parsed['total_entries']}, selected={len(imdb_parsed['selected_entries'])}")
    print(f"[OK] im.elf av-cam: {im_avcam_strs}")
    print(f"[OK] Wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
