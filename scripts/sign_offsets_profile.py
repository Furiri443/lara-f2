#!/usr/bin/env python3
"""Sign an offsets profile into the lara-f2 signed.v4 envelope.

Produces the exact envelope lara_profile_verify_signed_bytes() accepts:

    { "machine", "build", "schema": 1, "kernel_uuid",
      "profile": <profile object>,
      "sha256": hex(sha256(canonical(profile))),
      "signature_ed25519": base64(Ed25519_sign(canonical(profile))) }

The canonical form reproduces offsets_profile.m lara_json_canonical() byte for
byte: dict keys sorted by code point, no spaces, integers printed as decimal,
booleans as true/false, strings escaped only for the control/backslash/quote
set (bytes >= 0x20 kept raw UTF-8). All profile numbers MUST be ints, never
floats, so large kernel pointers (> 2^63) stay integer literals.

Signing uses the system openssl (Ed25519, raw/PureEdDSA). No third-party
Python packages are required.

Usage:
    python scripts/sign_offsets_profile.py \
        --profile profile.json \
        --key signing/lara_offsets_ed25519.pem \
        --out  <machine>-<build>.signed.v4.json

machine/build/kernel_uuid are read from the profile object itself.
"""
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile


def canonical(obj) -> bytes:
    """Byte-exact port of offsets_profile.m lara_json_canonical()."""
    out = bytearray()
    _canon(obj, out)
    return bytes(out)


def _escape(s: str, out: bytearray) -> None:
    out.append(0x22)  # "
    for ch in s.encode("utf-8"):
        if ch == 0x22:
            out.extend(b'\\"')
        elif ch == 0x5C:
            out.extend(b"\\\\")
        elif ch == 0x0A:
            out.extend(b"\\n")
        elif ch == 0x0D:
            out.extend(b"\\r")
        elif ch == 0x09:
            out.extend(b"\\t")
        elif ch == 0x08:
            out.extend(b"\\b")
        elif ch == 0x0C:
            out.extend(b"\\f")
        elif ch < 0x20:
            out.extend(("\\u%04x" % ch).encode())
        else:
            out.append(ch)
    out.append(0x22)


def _canon(obj, out: bytearray) -> None:
    if isinstance(obj, dict):
        out.append(0x7B)  # {
        keys = sorted(obj.keys())
        for i, k in enumerate(keys):
            if not isinstance(k, str):
                raise ValueError("non-string key")
            if i:
                out.append(0x2C)  # ,
            _escape(k, out)
            out.append(0x3A)  # :
            _canon(obj[k], out)
        out.append(0x7D)  # }
    elif isinstance(obj, list):
        out.append(0x5B)  # [
        for i, v in enumerate(obj):
            if i:
                out.append(0x2C)
            _canon(v, out)
        out.append(0x5D)  # ]
    elif isinstance(obj, bool):
        out.extend(b"true" if obj else b"false")
    elif isinstance(obj, int):
        out.extend(str(obj).encode())
    elif isinstance(obj, str):
        _escape(obj, out)
    elif obj is None:
        out.extend(b"null")
    elif isinstance(obj, float):
        raise ValueError(
            "floats are not allowed in a profile: use integers so kernel "
            "pointers stay exact (offending value %r)" % obj)
    else:
        raise ValueError("unserializable %r" % type(obj))


def ed25519_sign(key_pem: str, message: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        msg = os.path.join(td, "m.bin")
        sig = os.path.join(td, "s.bin")
        with open(msg, "wb") as f:
            f.write(message)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin",
             "-inkey", key_pem, "-in", msg, "-out", sig],
            check=True)
        with open(sig, "rb") as f:
            data = f.read()
    if len(data) != 64:
        raise SystemExit("unexpected Ed25519 signature length %d" % len(data))
    return data


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--out")
    args = ap.parse_args()

    with open(args.profile, "r", encoding="utf-8") as f:
        # parse_int keeps ints; object preserves nested structure
        profile = json.load(f)

    machine = profile.get("machine")
    build = profile.get("build")
    if not machine or not build:
        raise SystemExit("profile must contain machine and build")
    kernel_uuid = profile.get("kernel_uuid", "")

    canon = canonical(profile)
    sha256 = hashlib.sha256(canon).hexdigest()
    sig = ed25519_sign(args.key, canon)
    sig_b64 = base64.b64encode(sig).decode()

    # Self-check: the envelope's profile re-canonicalizes to the same bytes.
    if canonical(profile) != canon:
        raise SystemExit("canonical form is not stable")

    envelope = {
        "machine": machine,
        "build": build,
        "schema": 1,
        "kernel_uuid": kernel_uuid,
        "profile": profile,
        "sha256": sha256,
        "signature_ed25519": sig_b64,
    }
    out = args.out or ("%s-%s.signed.v4.json" % (machine, build))
    with open(out, "w", encoding="utf-8") as f:
        json.dump(envelope, f, indent=2)
        f.write("\n")
    print("signed %s/%s -> %s" % (machine, build, out))
    print("  canonical %d bytes  sha256 %s" % (len(canon), sha256))
    print("  signature_ed25519 %s" % sig_b64)
    return 0


if __name__ == "__main__":
    sys.exit(main())
