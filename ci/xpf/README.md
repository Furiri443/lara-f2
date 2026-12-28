# XPF struct-offset inputs for the offsets-profile workflow

Drop `<machine>-<build>.json` here (e.g. `iPhone13,2-24A5390f.json`) to feed the
`offsets-profile` GitHub workflow the XNU-24A struct side that XPF resolves:

```json
{
  "lara_offsets":   { "<name>": <u32>, ... },   // >= 68 entries (all of gLaraOffsets)
  "carrier_offsets":{ "proc_p_fd": <u32>, ... },// the 11 required carrier offsets
  "va_layout":      { "schema": 1, "kind": "kernel_va_layout", ... },
  "slide_leak":     { "schema": 1, "kind": "kaslr_decmpfs_leak", ... },
  "remote_call":    { ... },                    // optional (post-krw)
  "slide_pin":      { ... }                     // optional
}
```

build_a14_profile.py splices these into the profile; the workflow then signs and
bundles it. Prefer wiring the libxpf build to emit this file directly in the
workflow's "xpf offsets" step instead of committing it.
