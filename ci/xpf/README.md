# XPF / Worker inputs for the offsets-profile workflow

The `offsets-profile` workflow runs XPF on the kernelcache itself, so the struct
side (lara_offsets, carrier_offsets) is produced automatically -- nothing needs
to be committed here for it.

What XPF does NOT resolve are lara's exploit-tuning blocks: `slide_leak` and
`remote_call`. These are not fabricated by CI. To make a profile that loads on
device, drop a Worker export named `<machine>-<build>.extra.json` here, e.g.
`iPhone13,2-24A5390f.extra.json`:

```json
{
  "slide_leak":  { "schema": 1, "kind": "kaslr_decmpfs_leak", ... },
  "remote_call": { ... },                 // optional, post-krw
  "carrier_offsets": { ... }              // optional: override XPF's values
}
```

`scripts/xpf_to_lara.py --merge` splices these in; `build_a14_profile.py` then
assembles the full profile and the workflow signs it. Without a `slide_leak`
block the profile is still signed and bundled but marked incomplete -- do not
load it on device.

The raw XPF dump from each run is uploaded as the `a14-profile` artifact
(`raw_xpf.json`); use it to see XPF's real item names and fill any unmatched
offset via `OVERRIDES` in scripts/xpf_to_lara.py.
