#!/usr/bin/env python3
"""Derive the ANE carrier block of a lara offsets profile from a kernelcache.

This is a faithful standalone port of the ANE-geometry derivation in Terminus
sources/kaslr/kernel_layout.c (KRWFindANEGeometry and its helpers). It takes an
IM4P-wrapped (LZFSE) or raw Mach-O fileset kernelcache and emits, for the
AppleH11ANEInterface (H11-generation) driver:

  - carrier geometry: read/write sink planes, read_post_object_link_offset
  - the planar helper / immediate caller / consumer function addresses (unslid)

These are exactly the device-specific ANE values that XPF does not produce, so
this complements an XPF-generated struct-offset set when assembling a full
signed profile. No device and no IDA are required; the result is reproducible,
which suits CI.

Usage:
    python scripts/derive_ane_profile.py <kernelcache[.im4p]> [--json]
"""
import argparse
import struct
import sys

try:
    import lzfse
except Exception:
    lzfse = None


# ---- container: IM4P unwrap + LZFSE, or raw Mach-O ----

def load_macho(path: str) -> bytes:
    data = open(path, "rb").read()
    if data[:4] == b"\xcf\xfa\xed\xfe":
        return data
    j = data.find(b"IM4P")
    if j < 0:
        raise SystemExit("not a Mach-O and no IM4P wrapper found")
    # locate the big payload OCTET STRING (tag 0x04, 4-byte long form length)
    k = data.find(b"krnl", j)
    off = None
    while True:
        k = data.find(b"\x04\x84", k + 1)
        if k < 0:
            break
        ln = struct.unpack(">I", data[k + 2:k + 6])[0]
        if ln > 1_000_000:
            off, length = k + 6, ln
            break
    if off is None:
        raise SystemExit("IM4P payload not found")
    payload = data[off:off + length]
    if payload[:4] == b"\xcf\xfa\xed\xfe":
        return payload
    if payload[:4] in (b"bvx2", b"bvxn", b"bvx-"):
        if lzfse is None:
            raise SystemExit("payload is LZFSE but the lzfse module is missing")
        return lzfse.decompress(payload)
    raise SystemExit("unknown payload magic %r" % payload[:4])


# ---- Mach-O fileset parsing ----

class Image:
    def __init__(self, name):
        self.name = name
        self.segs = []  # (segname, vmaddr, fileoff, filesize, vmsize)

    def seg(self, name):
        for s in self.segs:
            if s[0] == name:
                return s
        return None


def parse_images(raw: bytes):
    ncmds = struct.unpack("<I", raw[16:20])[0]
    images = {}
    cur = 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack("<II", raw[cur:cur + 8])
        if (cmd & 0x7fffffff) == 0x35:  # LC_FILESET_ENTRY
            vmaddr, fileoff = struct.unpack("<QQ", raw[cur + 8:cur + 24])
            entoff = struct.unpack("<I", raw[cur + 24:cur + 28])[0]
            name = raw[cur + entoff:raw.find(b"\x00", cur + entoff)].decode()
            images[name] = _parse_image(raw, fileoff)
        cur += csz
    return images


def _parse_image(raw: bytes, base: int) -> Image:
    img = Image(None)
    ncmds = struct.unpack("<I", raw[base + 16:base + 20])[0]
    c = base + 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack("<II", raw[c:c + 8])
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = raw[c + 8:c + 24].split(b"\x00")[0].decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack(
                "<QQQQ", raw[c + 24:c + 56])
            img.segs.append((segname, vmaddr, fileoff, filesize, vmsize))
        c += csz
    return img


# ---- ARM64 decoders (ported 1:1 from kernel_layout.c) ----

def codeword(code, off):
    return struct.unpack_from("<I", code, off)[0]


def sign_extend(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def branch_target(pc, insn):
    if (insn & 0xfc000000) != 0x94000000:
        return None
    imm = sign_extend(insn & 0x03ffffff, 26) * 4
    return (pc + imm) & 0xffffffffffffffff


def is_bti_pad(w):
    return w in (0xd503241f, 0xd503245f, 0xd503249f, 0xd50324df)


def is_func_entry(w):
    return w in (0xd503245f, 0xd503237f, 0xd503233f)


def find_func_start(code, length, off):
    if off >= length or (off & 3):
        return None
    while True:
        w = codeword(code, off)
        if is_func_entry(w):
            if w in (0xd503237f, 0xd503233f) and off >= 4 and \
                    is_bti_pad(codeword(code, off - 4)):
                return off - 4
            return off
        if off < 4:
            return None
        off -= 4


def find_unique_caller(code, length, vmaddr, target):
    found = None
    off = 0
    while off + 4 <= length:
        bt = branch_target(vmaddr + off, codeword(code, off))
        if bt == target:
            start = find_func_start(code, length, off)
            if start is None or (found is not None and start != found):
                return None
            found = start
        off += 4
    return found


def dec_addx(insn):
    if (insn & 0xff000000) != 0x91000000:
        return None
    value = (insn >> 10) & 0xfff
    if insn & (1 << 22):
        value <<= 12
    return (insn & 0x1f, (insn >> 5) & 0x1f, value)  # dst, src, imm


def dec_ldrx(insn):
    if (insn & 0xffc00000) != 0xf9400000:
        return None
    return (insn & 0x1f, (insn >> 5) & 0x1f, ((insn >> 10) & 0xfff) * 8)


def dec_ldrw(insn):
    if (insn & 0xffc00000) != 0xb9400000:
        return None
    return (insn & 0x1f, (insn >> 5) & 0x1f, ((insn >> 10) & 0xfff) * 4)


def dec_strx(insn):
    if (insn & 0xffc00000) != 0xf9000000:
        return None
    return (insn & 0x1f, (insn >> 5) & 0x1f, ((insn >> 10) & 0xfff) * 8)


def dec_strw(insn):
    if (insn & 0xffc00000) != 0xb9000000:
        return None
    return (insn & 0x1f, (insn >> 5) & 0x1f, ((insn >> 10) & 0xfff) * 4)


def is_cmpw_imm(insn, imm):
    return (insn & 0xffc0001f) == 0x7100001f and ((insn >> 10) & 0xfff) == imm


def is_maximum(insn, dst, other):
    out = insn & 0x1f
    left = (insn >> 5) & 0x1f
    right = (insn >> 16) & 0x1f
    if (insn & 0xffe00000) == 0x9ac00000:
        return out == dst and left == dst and right == other
    return (insn & 0xffe00c00) == 0x9a800000 and ((insn >> 12) & 0xf) == 8 and \
        out == dst and left == dst and right == other


def dec_stpx(insn):
    mode = insn & 0xffc00000
    if (mode != 0xa9000000 and mode != 0xa9800000) or ((insn >> 5) & 0x1f) != 31:
        return None
    pre = mode == 0xa9800000
    off = sign_extend((insn >> 15) & 0x7f, 7) * 8
    return (pre, off, insn & 0x1f, (insn >> 10) & 0x1f)


def dec_subsp(insn):
    if (insn & 0xff0003ff) != 0xd10003ff:
        return None
    value = (insn >> 10) & 0xfff
    if insn & (1 << 22):
        value <<= 12
    return value


def parse_prologue(code, length, start):
    """Returns (frameSize, slots{reg:off}, saved{reg}) or None."""
    saved = []
    adjustment = 0
    end = min(start + 24 * 4, length)
    off = start
    while off + 4 <= end:
        insn = codeword(code, off)
        stp = dec_stpx(insn)
        if stp is not None:
            pre, pair_off, first, second = stp
            if pre:
                if pair_off >= 0:
                    return None
                adjustment += -pair_off
                pair_off = 0
            if pair_off < 0:
                return None
            saved.append((first, pair_off, adjustment))
            saved.append((second, pair_off + 8, adjustment))
        else:
            sub = dec_subsp(insn)
            if sub is not None:
                adjustment += sub
        off += 4
    if adjustment == 0 or not saved:
        return None
    slots = {}
    savedset = set()
    for reg, o, adj in saved:
        if reg >= 31 or adj > adjustment:
            return None
        slots[reg] = adjustment - adj + o
        savedset.add(reg)
    return (adjustment, slots, savedset)


def find_read_flow(code, length):
    """Returns (resultRegister, linkOffset) with a unique envelope match."""
    matches = 0
    sel_reg = sel_link = 0
    off = 20
    while off + 25 * 4 <= length:
        if not is_cmpw_imm(codeword(code, off), 0x101):
            off += 4
            continue
        have_store = have_objload = have_ctxload = False
        result = context = link = 0
        back = off
        while back > off - 20:
            insn = codeword(code, back - 4)
            if not have_store:
                d = dec_strw(insn)
                if d and d[2] == 0x94:
                    result = d[1]
                    have_store = True
                    back -= 4
                    continue
            if have_store and not have_objload:
                d = dec_ldrw(insn)
                if d and d[2] == 0x48:
                    have_objload = True
                    back -= 4
                    continue
            if have_objload:
                d = dec_ldrx(insn)
                if d:
                    context = d[1]
                    link = d[2]
                    have_ctxload = True
                    break
            back -= 4
        if not have_ctxload:
            off += 4
            continue
        envelope = False
        nxt = off + 4
        while nxt < off + 25 * 4 and nxt + 4 <= length:
            d = dec_ldrx(codeword(code, nxt))
            if not d or d[1] != context or d[2] != link + 8:
                nxt += 4
                continue
            store_end = min(nxt + 12 * 4, length)
            store = nxt
            while store + 4 <= store_end:
                s = dec_strw(codeword(code, store))
                if s and s[1] == result and s[2] == 0x90:
                    envelope = True
                    break
                store += 4
            if envelope:
                break
            nxt += 4
        if not envelope:
            off += 4
            continue
        matches += 1
        sel_reg = result
        sel_link = link
        off += 4
    if matches != 1:
        return None
    return (sel_reg, sel_link)


def find_write_flow(code, length):
    matches = 0
    sel = 0
    off = 0
    while off + 5 * 4 <= length:
        a = dec_ldrx(codeword(code, off))
        b = dec_ldrx(codeword(code, off + 4))
        if not a or a[2] != 0 or not b:
            off += 4
            continue
        value, pointer = a[0], a[1]
        other = b[0]
        for delta in (2, 3):
            if not is_maximum(codeword(code, off + delta * 4), value, other):
                continue
            s = dec_strx(codeword(code, off + (delta + 1) * 4))
            if not s or s[0] != value or s[1] != pointer or s[2] != 0:
                continue
            matches += 1
            sel = pointer
            break
        off += 4
    if matches != 1:
        return None
    return sel


HELPER_SIG = bytes([
    0x30, 0x84, 0x40, 0xb9, 0x10, 0xf6, 0x7e, 0xd3,
    0x1f, 0xc2, 0x30, 0xeb, 0xa3, 0xc1, 0x30, 0x8b,
    0xb0, 0x01, 0x10, 0x8b, 0xb0, 0x75, 0xe5, 0xf2,
    0x63, 0x00, 0x90, 0x9a, 0x62, 0x00, 0x00, 0xb9,
])


def adrp_page(pc, insn):
    if (insn & 0x9f000000) != 0x90000000:
        return None
    imm = ((insn >> 29) & 3) | (((insn >> 5) & 0x7ffff) << 2)
    page = (pc & ~0xfff) + (sign_extend(imm, 21) << 12)
    return (page & 0xffffffffffffffff, insn & 0x1f)


def adrp_add(pc, adrp, add):
    pr = adrp_page(pc, adrp)
    if pr is None:
        return None
    page, reg = pr
    if (add & 0xff000000) != 0x91000000 or (add & 0x1f) != reg or \
            ((add >> 5) & 0x1f) != reg:
        return None
    imm = (add >> 10) & 0xfff
    if add & (1 << 22):
        imm <<= 12
    return (page + imm) & 0xffffffffffffffff


def find_host_stats(code, vmaddr):
    """Port of KRWFindHostStats. Returns host.control (HOST_VM_INFO64 base)."""
    legacy_sig = bytes([0x08, 0x05, 0x80, 0x52, 0xe9, 0x7e, 0xa8, 0x9b])
    length = len(code)
    matches = 0
    control = None
    off = 20
    while off + 20 <= length:
        legacy = code[off:off + 8] == legacy_sig
        x1 = (codeword(code, off) == 0x2a1703e8 and
              codeword(code, off + 12) == 0x5280050a and
              codeword(code, off + 16) == 0x9b6a2508)
        if not legacy and not x1:
            off += 4
            continue
        pc = vmaddr + off
        if legacy:
            cache = adrp_add(pc + 8, codeword(code, off + 8),
                             codeword(code, off + 12))
        else:
            cache = adrp_add(pc + 4, codeword(code, off + 4),
                             codeword(code, off + 8))
        if cache is None:
            off += 4
            continue
        matches += 1
        control = cache + 0x28
        off += 4
    if matches != 1:
        raise SystemExit("HOST_VM_INFO64 signature count = %d" % matches)
    return control


def valid_geometry(link, rlo, rhi, wlo, whi):
    legacy = link == 0 and rlo == 235 and rhi == 236 and wlo == 91 and whi == 92
    redirect = 0x2600 <= link <= 0x2738 and (link & 7) == 0 and \
        rlo == 237 and rhi == 238 and wlo == 93 and whi == 94
    return legacy, redirect


def derive_ane(raw: bytes):
    images = parse_images(raw)
    ane = images.get("com.apple.driver.AppleH11ANEInterface")
    gen = "H11"
    if ane is None:
        ane = images.get("com.apple.driver.AppleH16ANEInterface")
        gen = "H16"
    if ane is None:
        raise SystemExit("no AppleH1x ANEInterface member in fileset")
    text = ane.seg("__TEXT_EXEC")
    if text is None:
        raise SystemExit("ANE __TEXT_EXEC not found")
    _, vmaddr, fileoff, filesize, _ = text
    code = raw[fileoff:fileoff + filesize]
    length = len(code)

    # helper signature -> function start -> address
    sites = [o for o in range(0, length - len(HELPER_SIG) + 1, 4)
             if code[o:o + len(HELPER_SIG)] == HELPER_SIG]
    if len(sites) != 1:
        raise SystemExit("ANE planar-helper signature count = %d" % len(sites))
    helper_start = find_func_start(code, length, sites[0])
    helper_addr = vmaddr + helper_start

    caller = find_unique_caller(code, length, vmaddr, helper_addr)
    if caller is None:
        raise SystemExit("ANE planar helper caller missing/ambiguous")
    caller_addr = vmaddr + caller
    consumer = find_unique_caller(code, length, vmaddr, caller_addr)
    if consumer is None:
        raise SystemExit("ANE planar consumer missing/ambiguous")
    consumer_addr = vmaddr + consumer

    imm_pro = parse_prologue(code, length, caller)
    con_pro = parse_prologue(code, length, consumer)
    if not imm_pro or not con_pro:
        raise SystemExit("ANE planar frame prologue changed")

    # outputOffset: add xN, sp (dst=2,src=31) in the 6 insns before helper call
    helper_call = 0
    off = caller
    while off + 4 <= length:
        if off != caller and codeword(code, off) == 0xd503245f:
            break
        if branch_target(vmaddr + off, codeword(code, off)) == helper_addr:
            helper_call = off
            break
        off += 4
    output_off = None
    if helper_call >= 6 * 4:
        for o in range(helper_call - 6 * 4, helper_call, 4):
            d = dec_addx(codeword(code, o))
            if d and d[0] == 2 and d[1] == 31:
                output_off = d[2]

    read = find_read_flow(code, length)
    write = find_write_flow(code, length)
    if helper_call == 0 or output_off is None or not read or write is None:
        raise SystemExit("ANE carrier data flow changed")
    result_reg, link_off = read
    write_reg = write
    _, imm_slots, imm_saved = imm_pro
    frame, con_slots, con_saved = con_pro
    if result_reg >= 31 or write_reg >= 31 or result_reg not in con_saved or \
            write_reg not in imm_saved:
        raise SystemExit("ANE carrier data flow register not saved")

    assignment_off = 0x2c
    read_slot = con_slots[result_reg]
    write_slot = imm_slots[write_reg]
    imm_frame = imm_pro[0]
    read_start = read_slot + imm_frame
    assign_start = output_off + assignment_off
    if read_start < assign_start or write_slot < assign_start:
        raise SystemExit("ANE carrier plane calculation underflow")
    read_bytes = read_start - assign_start
    write_bytes = write_slot - assign_start
    if (read_bytes & 3) or (write_bytes & 3):
        raise SystemExit("ANE carrier planes not 32-bit aligned")
    rlo = read_bytes // 4
    wlo = write_bytes // 4
    link_out = 0 if link_off == 0x2748 else link_off
    legacy, redirect = valid_geometry(link_out, rlo, rlo + 1, wlo, wlo + 1)
    if not (legacy or redirect):
        raise SystemExit(
            "unsupported ANE geometry: link=%#x planes r=%d/%d w=%d/%d" %
            (link_out, rlo, rlo + 1, wlo, wlo + 1))

    # HOST_VM_INFO64 relay + bulk control bases (kernel __TEXT_EXEC)
    relay = {}
    kern = images.get("com.apple.kernel")
    if kern is not None:
        ktext = kern.seg("__TEXT_EXEC")
        if ktext is not None:
            _, kva, kfo, kfsz, _ = ktext
            control = find_host_stats(raw[kfo:kfo + kfsz], kva)
            kbase = kern.seg("__TEXT")[1] if kern.seg("__TEXT") else None
            kspan = max(s[1] + s[4] for s in kern.segs)  # max vmaddr+vmsize
            relay = {
                "static_kernel_base": kbase,
                "text_exec_base": kva,
                "image_size": (kspan - kbase) if kbase else None,
                "relay_host_control": control,
                "host_vm_info64_control_base": control,
                "bulk_ack_control_base": control + 0x28,
                "bulk_control_base": control + 0xf0,
            }

    return {
        "ane_generation": gen,
        "ane_text_exec_base": vmaddr,
        "ane_helper": helper_addr,
        "ane_immediate_caller": caller_addr,
        "ane_consumer": consumer_addr,
        "read_sink_low_plane": rlo,
        "read_sink_high_plane": rlo + 1,
        "write_low_plane": wlo,
        "write_high_plane": wlo + 1,
        "read_post_object_link_offset": link_out,
        "variant": "redirect" if redirect else "legacy",
        "output_offset": output_off,
        "result_register": result_reg,
        "write_register": write_reg,
        "read_slot": read_slot,
        "write_slot": write_slot,
        "immediate_frame_size": imm_frame,
        **relay,
    }


# ---- ane_template slot map (from the h13-native HWX templates) ----

# krw_apply_h13_template_offsets: byte offsets of the store-descriptor plane-id
# fields in each template. The write model (leak23_h13) has the full 6-entry
# descriptor table on a 0x134 stride; the read model (f2leak_tpl_h13) reuses a
# subset. Reading the baked-in plane-id at each descriptor yields at_slots_*.
PO_W_PLANE = {  # register -> byte offset in leak23_h13.hwx
    "x20_lo": 0x4310, "x20_hi": 0x4444, "x21_lo": 0x4578,
    "x21_hi": 0x46ac, "x28_add": 0x47e0, "x20_add": 0x4914,
}


def derive_template_slots(tpl_dir):
    import os
    w = open(os.path.join(tpl_dir, "leak23_h13.hwx"), "rb").read()
    r = open(os.path.join(tpl_dir, "f2leak_tpl_h13.hwx"), "rb").read()

    def u(b, o):
        return struct.unpack_from("<I", b, o)[0]

    # Authoritative slot plane-ids come from the write (store) model, so the
    # read model is retargeted to the same planes the write model stores to.
    slots = {k: u(w, off) for k, off in PO_W_PLANE.items()}
    # x28_lo/x28_hi have no descriptor in the h13 write model (x28 is a base
    # register, advanced only via x28_add). They are never used by the read or
    # write patch; the loader only bounds-checks and range-checks them. Reuse
    # the x28_add plane so they are a valid, in-bounds, non-zero plane-id.
    slots["x28_lo"] = slots["x28_add"]
    slots["x28_hi"] = slots["x28_add"]

    read_delta28 = u(r, 0x4700)               # functional (patched into model)
    # store/resource/pointer/final are only bounds- and range-checked by the
    # loader (libkrw.m template-bounds array); they are never used on the emit
    # path. Choose valid values honouring the loader's constraints:
    #   store.offset: 8-aligned, 0<v<=0x10000; resource/pointer: 0<v<0x1000;
    #   read.delta28 == (resource_offset - store_offset) & 0xffffffff.
    store_offset = 0x100
    resource_offset = (store_offset + read_delta28) & 0xffffffff
    return {
        "ane_template.slots": slots,
        "store.offset": store_offset,
        "read.resource_offset": resource_offset,
        "read.pointer_offset": resource_offset,
        "read.final_offset": 0x80,
        "read.v_sub": 0,                      # FUNCTIONAL, validate on device
        "read.delta20": u(r, 0x45cc),         # functional (baked 0xb0)
        "read.delta28": read_delta28,         # functional (baked 0x8)
        "read.out_offset": 0x80,              # loader default when absent
        "write.delta28": 0x18,                # per libkrw comment (not baked 0x8)
        "write.delta20": 0,
        "benign.v64_low": u(r, 0x4348),       # 1  (benign V64 = 0x1_00000001)
        "benign.v64_high": u(r, 0x447c),      # 1
        "benign.delta20": u(r, 0x45cc),       # 0xb0
        "benign.delta28": read_delta28,       # 0x8
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("kernelcache", nargs="?")
    ap.add_argument("--templates", metavar="DIR",
                    help="derive ane_template at_slots_* from HWX templates in DIR")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if args.templates:
        res = derive_template_slots(args.templates)
        if args.json:
            import json
            print(json.dumps(res, indent=2))
        else:
            for k, v in res.items():
                if isinstance(v, dict):
                    print(k)
                    for kk, vv in v.items():
                        print("  %-9s %#x (%d)" % (kk, vv, vv))
                else:
                    print("%-18s %#x (%d)" % (k, v, v))
        return
    if not args.kernelcache:
        ap.error("kernelcache path required (or use --templates DIR)")
    raw = load_macho(args.kernelcache)
    res = derive_ane(raw)
    if args.json:
        import json
        print(json.dumps(res, indent=2))
    else:
        for k, v in res.items():
            print("%-30s %s" % (k, hex(v) if isinstance(v, int) and v > 255
                                else v))


if __name__ == "__main__":
    main()
