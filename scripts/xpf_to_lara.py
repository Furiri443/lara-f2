#!/usr/bin/env python3
"""Map a raw XPF offset dump (scripts/ci/xpf_dump.m output) into the struct side
of a lara offsets profile: lara_offsets (the 68 gLaraOffsets), carrier_offsets
(the 11 required) and a classic/wide va_layout. Reports coverage so gaps are
visible.

XPF item keys look like "kernelStruct.proc.p_pid" / "kernelSymbol.kernproc";
lara names look like "off_proc_p_pid". Both normalise to "proc_p_pid", so most
map directly; unmatched names are reported, not guessed.

slide_leak and remote_call are lara exploit-tuning blocks that XPF does not
resolve. They are NOT fabricated here: pass a JSON file with --merge (e.g. a
block exported from the Worker) to splice them in. Without them the emitted
xpf.json is still valid input to build_a14_profile.py, which will mark the
profile incomplete until slide_leak is present.
"""
import argparse, json, re, sys

LARA_OFFSETS = [
    "off_arm_kernel_saved_state_sp","off_filedesc_fd_cdir","off_filedesc_fd_ofiles",
    "off_fileglob_fg_data","off_fileglob_fg_flag","off_fileproc_fp_glob",
    "off_ipc_entry_ie_object","off_ipc_port_ip_kobject","off_ipc_space_is_table",
    "off_label_l_perpolicy_amfi","off_label_l_perpolicy_sandbox",
    "off_namecache_nc_child_tqe_next","off_namecache_nc_dvp","off_namecache_nc_name",
    "off_namecache_nc_vp","off_proc_p_fd","off_proc_p_flag","off_proc_p_list_le_next",
    "off_proc_p_list_le_prev","off_proc_p_name","off_proc_p_pid","off_proc_p_proc_ro",
    "off_proc_p_textvp","off_proc_ro_p_ucred","off_proc_ro_pr_task","off_task_itk_space",
    "off_task_map","off_task_task_exc_guard","off_task_threads_next","off_thread_ast",
    "off_thread_ctid","off_thread_guard_exc_info_code","off_thread_mach_exc_info_code",
    "off_thread_mach_exc_info_exception_type","off_thread_mach_exc_info_os_reason",
    "off_thread_machine_contextdata","off_thread_machine_jop_pid",
    "off_thread_machine_kstackptr","off_thread_machine_rop_pid","off_thread_machine_upcb",
    "off_thread_mutex_lck_mtx_data","off_thread_options","off_thread_ro_tro_proc",
    "off_thread_ro_tro_task","off_thread_t_tro","off_thread_task_threads_next",
    "off_ucred_cr_label","off_vm_map_entry_links_next","off_vm_map_entry_vme_alias",
    "off_vm_map_entry_vme_object_or_delta","off_vm_map_hdr","off_vm_map_header_links_next",
    "off_vm_map_header_nentries","off_vm_named_entry_backing_copy","off_vm_named_entry_size",
    "off_vm_object_ref_count","off_vm_object_vo_un1_vou_size","off_vnode_v_data",
    "off_vnode_v_flag","off_vnode_v_iocount","off_vnode_v_mount","off_vnode_v_name",
    "off_vnode_v_ncchildren_tqh_first","off_vnode_v_nclinks_lh_first","off_vnode_v_parent",
    "off_vnode_v_usecount","off_vnode_v_writecount","sizeof_ipc_entry",
]

CARRIER_OFFSETS = [
    "proc_p_fd","filedesc_fd_ofiles","fileproc_fp_glob","fileglob_fg_data",
    "socket_rcv_queue","socket_rcv_tail","socket_rcv_flags",
    "mbuf_m_data","mbuf_m_ext_buf","mbuf_m_ext_size","mbuf_m_ext_refflags",
]

# Explicit lara-name -> XPF-key overrides for cases the normaliser misses.
# Fill from the first CI run's raw_xpf.json when a name is reported unmatched.
OVERRIDES = {}

_PREFIX = re.compile(r'^(kernel(struct|symbol|constant|offset|enum)|struct)\.', re.I)

def norm(s):
    s = s.strip()
    s = _PREFIX.sub('', s)
    s = s.lower()
    s = re.sub(r'^(off_|sizeof_)', '', s)
    s = s.replace('.', '_').replace('-', '_')
    s = re.sub(r'_+', '_', s)
    return s

def va_layout_classic():
    bits = 39
    vmask = (1 << bits) - 1
    return {
        "schema": 1, "kind": "kernel_va_layout", "active_band": "classic",
        "bits": bits, "va_mask": vmask, "sign_bit": 1 << (bits - 1),
        "sign_extend_mask": (~vmask) & 0xffffffffffffffff,
        "top_byte_tag": False, "tag_bits": 8, "tag_mask": 0xff00000000000000,
        "tag_shift": 56, "preserve_tag": False, "canonical_top_byte": 0xff,
        "kernel_va_ranges": [[0xfffffff000000000, 0xfffffff100000000]],
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", required=True, help="raw_xpf.json from xpf_dump")
    ap.add_argument("--merge", help="JSON with lara-side blocks to splice "
                    "(slide_leak, remote_call, carrier_offsets overrides)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    raw = json.load(open(a.raw))
    index = {}
    for k, v in raw.items():
        index.setdefault(norm(k), (k, v))

    lara_offsets, missing = {}, []
    for name in LARA_OFFSETS:
        key = None
        if name in OVERRIDES and norm(OVERRIDES[name]) in index:
            key = norm(OVERRIDES[name])
        elif norm(name) in index:
            key = norm(name)
        if key is None:
            missing.append(name); continue
        lara_offsets[name] = int(index[key][1]) & 0xffffffff

    carrier, carrier_missing = {}, []
    for name in CARRIER_OFFSETS:
        if norm(name) in index:
            carrier[name] = int(index[norm(name)][1]) & 0xffffffff
        else:
            carrier_missing.append(name)

    out = {"lara_offsets": lara_offsets, "va_layout": va_layout_classic()}
    if carrier:
        out["carrier_offsets"] = carrier

    if a.merge:
        merged = json.load(open(a.merge))
        if isinstance(merged.get("carrier_offsets"), dict):
            out.setdefault("carrier_offsets", {}).update(merged["carrier_offsets"])
            carrier_missing = [n for n in CARRIER_OFFSETS if n not in out["carrier_offsets"]]
        for blk in ("slide_leak", "remote_call", "slide_pin"):
            if blk in merged:
                out[blk] = merged[blk]

    with open(a.out, "w") as f:
        json.dump(out, f, indent=1)

    total = len(LARA_OFFSETS)
    print(f"lara_offsets: {len(lara_offsets)}/{total} resolved")
    if missing:
        print(f"  MISSING ({len(missing)}): {', '.join(missing)}")
    print(f"carrier_offsets: {len(out.get('carrier_offsets', {}))}/{len(CARRIER_OFFSETS)}")
    if carrier_missing:
        print(f"  MISSING: {', '.join(carrier_missing)}")
    for blk in ("slide_leak", "remote_call"):
        print(f"{blk}: {'present' if blk in out else 'ABSENT (pass via --merge from Worker)'}")
    # Non-zero exit when the struct side is incomplete, so CI can gate on it.
    return 1 if (missing or carrier_missing) else 0

if __name__ == "__main__":
    sys.exit(main())
