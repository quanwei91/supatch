#!/usr/bin/env python3
"""Static ABI layout gate for the resident KPM loader agent.

A standard LKM's .gnu.linkonce.this_module section IS the kernel's
`struct module` layout at compile time. The kernel interprets it with its
OWN compile-time struct layout, so a mismatch crashes in mod_sysfs_setup
(or earlier) during finit_module. This script refuses to ship an agent
whose this_module layout does not match the target kernel's BTF.

Usage:
  check_layout.py --btf <target /sys/kernel/btf/vmlinux> --ko <kpm_host.ko>
  check_layout.py --btf <btf> --struct-size 1088          # BTF info only

Cross-check: `--btf` gives the target `struct module` size + key field
offsets; `--ko` gives the built agent's `.gnu.linkonce.this_module` size
and vermagic flags. PASS requires exact size match and flag compatibility.
"""
import argparse
import struct
import sys


def parse_btf_struct(path, want="module"):
    d = open(path, "rb").read()
    magic, ver, flags, hdr_len = struct.unpack_from("<HBB I", d, 0)
    assert magic == 0xEB9F, f"bad BTF magic 0x{magic:x}"
    type_off, type_len, str_off, str_len = struct.unpack_from("<IIII", d, 8)
    str_base = hdr_len + str_off
    strs = d[str_base:str_base + str_len]

    def cstr(o):
        e = strs.find(b"\x00", o)
        return strs[o:e].decode("utf-8", "replace")

    ts, te = hdr_len + type_off, hdr_len + type_off + type_len
    name_off = strs.find(want.encode() + b"\x00")
    if name_off < 0:
        raise RuntimeError(f"struct {want} not found in BTF strings")
    hits = []
    for p in range(ts, te - 4, 4):
        no, info, size = struct.unpack_from("<III", d, p)
        if no == name_off and ((info >> 24) & 0x1f) == 4:  # STRUCT
            vlen, kflag = info & 0xffff, (info >> 31) & 1
            members = []
            mp = p + 12
            for _ in range(vlen):
                mno, mt, moff = struct.unpack_from("<III", d, mp)
                mp += 12
                bitoff = (moff & 0xffffff) if kflag else moff
                members.append((cstr(mno), bitoff // 8))
            hits.append((size, members))
    if not hits:
        raise RuntimeError(f"STRUCT {want} not found in BTF types")
    return hits[0]


def parse_ko(path):
    d = open(path, "rb").read()
    assert d[:4] == b"\x7fELF", "not an ELF"
    e_shoff = struct.unpack_from("<Q", d, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", d, 0x3a)[0]
    e_shnum = struct.unpack_from("<H", d, 0x3c)[0]
    e_shstrndx = struct.unpack_from("<H", d, 0x3e)[0]

    def sh(i):
        return struct.unpack_from("<IIQQQQIIQQ", d, e_shoff + i * e_shentsize)

    strtab = sh(e_shstrndx)
    strd = d[strtab[4]:strtab[4] + strtab[5]]

    def sname(s):
        return strd[s[0]:strd.find(b"\x00", s[0])].decode("utf-8", "replace")

    this_mod_size = None
    vermagic = None
    rela_offsets = []
    for i in range(e_shnum):
        s = sh(i)
        nm = sname(s)
        if nm == ".gnu.linkonce.this_module":
            this_mod_size = s[5]
        elif nm == ".rela.gnu.linkonce.this_module":
            for off in range(0, s[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", d, s[4] + off)
                rela_offsets.append(r_off)
        elif nm == ".modinfo":
            blob = d[s[4]:s[4] + s[5]]
            for part in blob.split(b"\x00"):
                if part.startswith(b"vermagic="):
                    vermagic = part[len(b"vermagic="):].decode("utf-8", "replace")
    return this_mod_size, vermagic, rela_offsets


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--btf", required=True)
    ap.add_argument("--ko")
    ap.add_argument("--struct-size", type=int)
    ap.add_argument("--expect-flags", default="SMP preempt mod_unload modversions aarch64")
    args = ap.parse_args()

    btf_size, members = parse_btf_struct(args.btf, "module")
    print(f"[BTF] struct module size = {btf_size}")
    for k in ("name", "mkobj", "sect_attrs", "holders_dir", "init", "exit", "state"):
        for n, o in members:
            if n == k:
                print(f"      {k:<14} = {o}")

    if args.struct_size is not None:
        print(f"[INFO] --struct-size={args.struct_size}")
        return 0

    if not args.ko:
        ap.error("--ko required unless --struct-size given")

    ko_size, vermagic, rela_offsets = parse_ko(args.ko)
    print(f"[KO ] .gnu.linkonce.this_module = {ko_size}")
    print(f"[KO ] vermagic = {vermagic}")
    print(f"[KO ] this_module rela offsets = {rela_offsets}")

    ok = True
    if ko_size != btf_size:
        print(f"[FAIL] struct module layout mismatch: ko={ko_size} vs target BTF={btf_size}")
        print("       finit_module will misparse this_module -> crash in mod_sysfs_setup")
        ok = False
    else:
        print("[PASS] this_module size matches target kernel exactly")

    # The agent defines module_init/module_exit, so .rela.this_module MUST
    # relocate the target's `init` and `exit` function-pointer offsets exactly.
    # Coincidental hits on other fields (e.g. a 968 that is some other field)
    # are not enough: a shifted exit pointer still corrupts the module struct.
    key = {n: o for n, o in members if n in ("init", "exit")}
    if rela_offsets and key:
        missing = [f"{n}@{o}" for n, o in key.items() if o not in rela_offsets]
        if missing:
            print(f"[FAIL] this_module relocations miss target key fields: {missing}")
            print(f"       rela={rela_offsets} need init/exit={key} -> wrong offset -> crash")
            ok = False
        else:
            print(f"[PASS] init/exit relocations match target offsets {key}")
    field_offsets = {o for _, o in members}
    bad_rela = [r for r in rela_offsets if r not in field_offsets]
    if bad_rela:
        print(f"[FAIL] this_module relocations not on any target field offset: {bad_rela}")
        ok = False

    if vermagic:
        flags = vermagic.split(" ", 1)[1] if " " in vermagic else vermagic
        # version string before first space is ignored when MODVERSIONS; flags must match
        if args.expect_flags and flags != args.expect_flags:
            print(f"[WARN] vermagic flags differ: got '{flags}' expect '{args.expect_flags}'")
            ok = False
        else:
            print(f"[PASS] vermagic flags match '{flags}'")

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
