#!/usr/bin/env python3
"""Assemble the lara offsets profile for iPhone13,2 / 24A5390f (A14 / H13).

Merges three sources into one `profile` object (the inner object that
sign_offsets_profile.py wraps into a signed.v4 envelope):

  1. ANE carrier + HOST_VM_INFO64 relay/bulk + static kernel values, derived
     from the kernelcache        (derive_ane_profile.derive_ane)
  2. the h13 ane_template slot map, derived from the HWX templates
                                  (derive_ane_profile.derive_template_slots)
  3. the XNU-24A struct side -- lara_offsets (68), carrier_offsets (11),
     va_layout, slide_leak, remote_call -- supplied by XPF via --xpf-offsets.

Without --xpf-offsets the tool still writes a profile with sources (1)+(2) and
the sealed template catalog, leaving the struct blocks empty: that draft does
NOT validate on device (it has no lara_offsets), it exists so the ANE side can
be reviewed and so CI can splice XPF output in later. With --xpf-offsets the
output is complete and ready to sign.

Usage:
    python scripts/build_a14_profile.py \
        --kernelcache <kc[.im4p]> --repo . \
        [--xpf-offsets xpf.json] --out profile.json
"""
import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from derive_ane_profile import load_macho, derive_ane, derive_template_slots

MACHINE = "iPhone13,2"
BUILD = "24A5390f"

# patch_offsets == krw_apply_h13_template_offsets (structural template offsets).
POR = {"p_x21_lo": 0x4310, "p_x21_hi": 0x4444, "p_x20_add": 0x4578,
       "p_x28_add": 0x46ac, "v64_lo": 0x4348, "v64_hi": 0x447c,
       "delta20": 0x45cc, "delta28": 0x4700}
POW = {"p_x20_lo": 0x4310, "p_x20_hi": 0x4444, "p_x21_lo": 0x4578,
       "p_x21_hi": 0x46ac, "p_x28_add": 0x47e0, "p_x20_add": 0x4914,
       "x20_lo_value": 0x4348, "x20_lo_zero": 0x4364, "x20_hi_value": 0x447c,
       "x20_hi_zero": 0x4498, "x21_lo_value": 0x45b0, "x21_lo_zero": 0x45cc,
       "x21_hi_value": 0x46e4, "x21_hi_zero": 0x4700, "x28_add_zero": 0x4818,
       "x28_add_value": 0x4834, "x20_add_zero": 0x494c, "x20_add_zero2": 0x4968}

# Sealed Terminus-style catalog for subtype 4 (H13 redirect).
SEALED = {
    "read": ("read_h13_template", 65536),
    "write": ("write_max_template", 81920),
    "exact_write": ("write_exact6_template", 81920),
    "zero": ("zero_h18_template", 81920),
}


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def sealed_templates(repo):
    d = os.path.join(repo, "lara", "kexploit", "terminus_templates")
    out = {}
    cat = hashlib.sha256()
    for key, (name, size) in SEALED.items():
        p = os.path.join(d, name + ".hwx")
        got = os.path.getsize(p)
        if got != size:
            raise SystemExit("%s size %d != expected %d" % (name, got, size))
        sha = sha256_file(p)
        out[key] = {"name": name, "size": size, "sha256": sha}
        cat.update(bytes.fromhex(sha))
    out["catalog_sha256"] = cat.hexdigest()
    return out


def ane_template_block(slots_raw):
    s = slots_raw["ane_template.slots"]
    return {
        "schema": 1,
        "kind": "ane_f2_slot_map",
        "store": {"offset": slots_raw["store.offset"]},
        "slots": {
            "x20_lo": s["x20_lo"], "x20_hi": s["x20_hi"],
            "x21_lo": s["x21_lo"], "x21_hi": s["x21_hi"],
            "x28_lo": s["x28_lo"], "x28_hi": s["x28_hi"],
            "x20_add": s["x20_add"], "x28_add": s["x28_add"],
        },
        "read": {
            "resource_offset": slots_raw["read.resource_offset"],
            "pointer_offset": slots_raw["read.pointer_offset"],
            "final_offset": slots_raw["read.final_offset"],
            "v_sub": slots_raw["read.v_sub"],
            "delta20": slots_raw["read.delta20"],
            "delta28": slots_raw["read.delta28"],
            "out_offset": slots_raw["read.out_offset"],
        },
        "benign": {
            "v64_low": slots_raw["benign.v64_low"],
            "v64_high": slots_raw["benign.v64_high"],
            "delta20": slots_raw["benign.delta20"],
            "delta28": slots_raw["benign.delta28"],
        },
        "write": {
            "delta28": slots_raw["write.delta28"],
            "delta20": slots_raw["write.delta20"],
        },
        "patch_offsets": {"read": POR, "write": POW},
    }


def build(kernelcache, repo, xpf):
    raw = load_macho(kernelcache)
    ane = derive_ane(raw)
    slots_raw = derive_template_slots(os.path.join(repo, "lara", "kexploit"))

    RL, RH = ane["read_sink_low_plane"], ane["read_sink_high_plane"]
    WL, WH = ane["write_low_plane"], ane["write_high_plane"]
    LINK = ane["read_post_object_link_offset"]
    CONTROL = ane["relay_host_control"]

    profile = {
        "machine": MACHINE,
        "build": BUILD,
        "schema": 1,
        "kernel_uuid": "EACA5D1F-0252-3994-A605-1B2B58709EAF",
        "extra_db_offsets": {
            "static_kernel_base": ane["static_kernel_base"],
            "text_exec_base": ane["text_exec_base"],
            "image_size": ane["image_size"],
            "hwx_cpusubtype": 4,
            "zero_map_count": 2,
            "ane_helper": ane["ane_helper"],
            "ane_consumer": ane["ane_consumer"],
            "ane_immediate_caller": ane["ane_immediate_caller"],
            "host_vm_info64_control_base": CONTROL,
            "read_sink_low_plane": RL,
            "write_low_plane": WL,
        },
        "ane_template": ane_template_block(slots_raw),
        "carrier": {
            "read_sink_low_plane": RL, "read_sink_high_plane": RH,
            "write_low_plane": WL, "write_high_plane": WH,
            "read_post_object_link_offset": LINK,
            "zero_map_count": 2, "ane_generation": ane["ane_generation"],
        },
        "read_relay": {
            "host_vm_info64_control_base": CONTROL,
            "host_vm_info64_data_base": 0,
            "host_vm_info64_size": 0x1a0,
            "read_sink_low_plane": RL, "read_sink_high_plane": RH,
            "write_low_plane": WL, "write_high_plane": WH,
            "read_post_object_link_offset": LINK,
            "zero_map_count": 2, "host_stats_variant": "x1",
        },
        "bulk_read": {
            "control_base": ane["bulk_control_base"],
            "ack_control_base": ane["bulk_ack_control_base"],
            "data_base": 0, "ack_data_base": 0,
            "flavor": 3, "count": 4, "ack_flavor": 5, "ack_count": 12,
        },
        "templates": sealed_templates(repo),
    }

    if xpf:
        x = json.load(open(xpf, "r", encoding="utf-8"))
        lo = x.get("lara_offsets", {})
        profile["lara_offsets"] = lo
        profile["carrier_offsets"] = x.get("carrier_offsets", {})
        n = len(lo)
        profile["completeness"] = {"covered": n, "total": n}
        profile["missing"] = []
        for k in ("va_layout", "slide_leak", "remote_call", "slide_pin"):
            if k in x:
                profile[k] = x[k]
        complete = n >= 68 and "va_layout" in profile and "slide_leak" in profile
    else:
        complete = False
    return profile, complete


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernelcache", required=True)
    ap.add_argument("--repo", default=".")
    ap.add_argument("--xpf-offsets")
    ap.add_argument("--out", default="iPhone13,2-24A5390f.profile.json")
    args = ap.parse_args()
    profile, complete = build(args.kernelcache, args.repo, args.xpf_offsets)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(profile, f, indent=2)
        f.write("\n")
    print("wrote %s (%d top-level keys)" % (args.out, len(profile)))
    if complete:
        print("COMPLETE: sign with scripts/sign_offsets_profile.py")
    else:
        print("DRAFT: ANE side only. Provide --xpf-offsets with lara_offsets "
              "(>=68), carrier_offsets, va_layout and slide_leak, then re-run "
              "to get a signable profile.", file=sys.stderr)


if __name__ == "__main__":
    main()
