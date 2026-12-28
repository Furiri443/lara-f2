# iPhone13,2 / 24A5390f (A14, T8101, H13 ANE) offset bring-up

Target device build whose kernel this binds to:

| field | value |
|---|---|
| machine | `iPhone13,2` |
| build | `24A5390f` |
| kernel_uuid (`com.apple.kernel` LC_UUID) | `EACA5D1F-0252-3994-A605-1B2B58709EAF` |
| static_kernel_base | `0xfffffff00700c000` |
| ANE kext | `com.apple.driver.AppleH11ANEInterface` (H11 generation) |
| hwx_cpusubtype | `4` (H13) |

The kernel UUID above was read from the `com.apple.kernel` fileset member of
`kernelcache.release.iphone13` and **matches the device** (confirmed earlier
from the on-device KASLR report: load `0xfffffff031e10000` − slide
`0x2ae04000` = `0xfffffff00700c000`). The release kernelcache is therefore the
exact kernel the device runs, so these static values are safe to bind.

## ANE carrier block (device-specific, derived from the kernelcache)

Produced by `scripts/derive_ane_profile.py`, a standalone port of the ANE
geometry derivation in Terminus `sources/kaslr/kernel_layout.c`
(`KRWFindANEGeometry` / `KRWFindHostStats` and helpers). It needs no device and
no IDA, so it is reproducible in CI. Raw machine-readable output lives in
`a14_24A5390f_ane_derived.json`.

| value | result | note |
|---|---|---|
| carrier variant | **redirect** | H11 redirect geometry (matches H13) |
| read_sink planes | **237 / 238** | redirect read planes |
| write planes | **93 / 94** | redirect write planes |
| read_post_object_link_offset | `0x2700` | in `[0x2600, 0x2738]`, 8-aligned |
| ane_helper | `0xfffffff00899a810` | unique PlanarMap helper (function start) |
| ane_immediate_caller | `0xfffffff008999390` | its unique caller (function start) |
| ane_consumer | `0xfffffff008983724` | the caller's unique caller (function start) |
| ane_text_exec_base | `0xfffffff00893adb0` | ANE `__TEXT_EXEC` vmaddr (not page aligned; kexts are packed) |
| relay_host_control / host_vm_info64_control_base | `0xfffffff00acbc130` | HOST_VM_INFO64 control, `com.apple.kernel:__data` (RW) |
| bulk_ack_control_base | `0xfffffff00acbc158` | `= control + 0x28` |
| bulk_control_base | `0xfffffff00acbc220` | `= control + 0xf0` |
| zero_map_count | `2` | redirect |

Cross-checks: the derivation reproduces Terminus's redirect geometry exactly
(the same planes/link Terminus derives on-device); IDA (research kernelcache,
same addresses) confirms `ane_helper` / `ane_immediate_caller` / `ane_consumer`
are all function entries, and `relay_host_control` lands in writable kernel
`__data`.

Why this path: lara's write/zero is a leak23 store-slot patch
(`krw_load_write_model` + `kwrite64_exact(addr,0)`), **not** the zero-redirect
model that Terminus's A14 bring-up hit a wall on at `createProgramInstanceForModel`.
So the H13 redirect carrier above is expected to carry lara's R/W where the
Terminus zero model could not.

## Still required to assemble a loadable, signed profile

A profile only validates (`lara_profile_validate_root`) with the full set, so
these must be supplied before signing:

1. **68 kernel struct offsets** (`lara_offsets`) + **11 `carrier_offsets`** +
   **`va_layout`** + **`slide_leak`** — from XPF (building on CI). These are
   XNU-24A struct layout, not ANE/device specific.
2. **`ane_template` slot map** for `leak23_h13`: `at_slots_*` and
   `at_write_delta28` (the `po_*` patch offsets are already hardcoded in
   `krw_apply_h13_template_offsets`; `at_read_out_offset` defaults to `0x80`).
   Derived from the `leak23_h13.hwx` template, not the kernelcache.
3. Merge (1)+(2)+(the ANE block above) into one `profile` object, sign with
   `scripts/sign_offsets_profile.py` (local Ed25519 key; verifies via the
   secondary key added to `offsets_pubkey.h`), bundle + seed to
   `Library/Caches/offsets_profiles/iPhone13,2-24A5390f.signed.v4.json`.
4. **On-device validation** and iteration via logs (wrong offsets risk panic —
   bring up read first, then write/zero).
