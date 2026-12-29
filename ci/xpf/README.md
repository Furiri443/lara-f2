# XPF struct-side inputs for the offsets-profile workflow

**libxpf.dylib ships as an iOS (device) dylib**, so XPF cannot be linked or run
on a macOS GitHub runner. The `offsets-profile` workflow therefore does NOT run
XPF. It derives the ANE block from the kernelcache in CI (pure Python) and takes
the kernel struct side from a file committed here:

`ci/xpf/<machine>-<build>.json`, e.g. `iPhone13,2-24A5390f.json`:

```json
{
  "lara_offsets":    { "off_proc_p_pid": 96, ... },  // all 68 gLaraOffsets
  "carrier_offsets": { "proc_p_fd": 20, ... },        // the 11 required
  "va_layout":       { "schema": 1, "kind": "kernel_va_layout", ... },
  "slide_leak":      { "schema": 1, "kind": "kaslr_decmpfs_leak", ... },
  "remote_call":     { ... }                          // optional, post-krw
}
```

Produce this file by running XPF where it can run:

- **On an iOS device**: build `scripts/ci/xpf_dump.m` for iOS against
  `lara/lib/libxpf.dylib`, run it on the target to dump the raw XPF items, then
  map them to lara names with `scripts/xpf_to_lara.py` (add slide_leak /
  remote_call, which XPF does not resolve, from the Worker).
- **From XPF source**: build a macOS XPF CLI from source and emit the same JSON;
  that build step could then run directly in this workflow.

Without this file the workflow still assembles + signs an ANE-only draft and
builds the app, but the draft is not device-loadable (the on-device validator
rejects it for the missing struct/slide_leak blocks).
