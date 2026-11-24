#!/usr/bin/env python3
"""Third, dependency-free check of vectors.json (Python stdlib only).

Recomputes from each envelope: JCS without "signatures", the pre-image, its SHA-256, the
SHA-256 of the full envelope JCS, and the composite kid. It also checks the structural rules
(both signatures present, unpadded canonical base64url, 64 / 3309 bytes, integer exp > iat).
It does not verify signatures; verify-rust/ does that.

Usage: python3 verify.py [vectors.json]
"""
import base64, hashlib, json, sys

DOMAIN = b"PQ-AGENTIC-DELEGATION-V1"


def jcs(v):
    # Equivalent to RFC 8785 for ASCII member names, strings and integers (the only types used).
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64u_strict(s):
    if "=" in s:
        return None
    try:
        b = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        return None
    return b if b64u(b) == s else None


def structural(env):
    sigs = env.get("signatures")
    if not isinstance(sigs, dict) or set(sigs) != {"ed25519", "ml_dsa_65"}:
        return False
    e, m = b64u_strict(sigs["ed25519"]), b64u_strict(sigs["ml_dsa_65"])
    if e is None or m is None or len(e) != 64 or len(m) != 3309:
        return False
    iat, exp = env.get("iat"), env.get("exp")
    return isinstance(iat, int) and isinstance(exp, int) and exp > iat


def main(path):
    d = json.load(open(path))
    fails = 0
    for name, k in d["keys"].items():
        cat = bytes.fromhex(k["ed25519_public_key_hex"]) + bytes.fromhex(k["ml_dsa_65_public_key_hex"])
        kid = "shake256:" + b64u(hashlib.shake_256(cat).digest(32))
        ok = kid == k["composite_kid"]
        fails += not ok
        print(f"keys/{name:<9} kid {'ok' if ok else 'MISMATCH'}")
    for c in d["cases"]:
        env, i = c["envelope"], c["intermediate"]
        rest = {k: v for k, v in env.items() if k != "signatures"}
        body = jcs(rest)
        pre = DOMAIN + b"\x00" + body.encode()
        ok = (body == i["jcs_without_signatures"] and pre.hex() == i["preimage_hex"]
              and hashlib.sha256(pre).hexdigest() == i["preimage_sha256"]
              and hashlib.sha256(jcs(env).encode()).hexdigest() == i["envelope_jcs_sha256"])
        # Structure must agree with the expected outcome: only MALFORMED cases are structurally bad.
        struct_ok = structural(env) == (c["expected"] != "MALFORMED")
        fails += not (ok and struct_ok)
        print(f"{c['id']:<7} intermediates {'ok' if ok else 'MISMATCH'}  structure {'ok' if struct_ok else 'MISMATCH'}")
    print("ALL PASS" if fails == 0 else "FAILURES")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "vectors.json")
