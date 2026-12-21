#!/usr/bin/env python3
"""Layout check: TSMH-1's memory graph is Argon2id's.

Loads tsmh1_ref.py unchanged and swaps only its two primitives for Argon2id's (RFC 9106):

  * TurboSHAKE256 under each role byte -> BLAKE2b `H0` (v = 0x13, y = 2), the variable-length
    hash `H'` for the initial blocks and the tag, and `G(0, G(0, Z))` address blocks;
  * the compression `G` -> Argon2's BlaMka permutation `P`, row-wise then column-wise.

The reference's own fill loop, index mapping, address counter and lane logic are left as they
are. With those substitutions it must reproduce the RFC 9106 section 5.3 Argon2id tag. If it
does, the DAG, the reference-set mapping, the hybrid addressing and the pass > 0 XOR are
Argon2id's, which is what lets TSMH-1 inherit Argon2id's pebbling analysis.

This file is the only place BLAKE2b appears, and only through Python's hashlib. It is a test of
the layout and is not part of TSMH-1.

    python3 argon2id_layout_check.py
"""
import hashlib
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("tsmh1_ref", os.path.join(_HERE, "tsmh1_ref.py"))
ref = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ref)

_M = (1 << 64) - 1
_LO = 0xFFFFFFFF
ARGON2_VERSION = 0x13
ARGON2_TYPE_ID = 2

# RFC 9106 sec. 5.3: Argon2id, 32 KiB, 3 passes, 4 lanes, 32-byte tag.
RFC9106_ARGON2ID_TAG = bytes.fromhex(
    "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")


def blake2b(data, n):
    return hashlib.blake2b(data, digest_size=n).digest()


def h_prime(x, t):
    """Argon2's variable-length hash H'^t(x) (RFC 9106 sec. 3.3)."""
    if t <= 64:
        return blake2b(ref.le32(t) + x, t)
    r = -(-t // 32) - 2
    v = blake2b(ref.le32(t) + x, 64)
    out = v[:32]
    for _ in range(r - 1):
        v = blake2b(v, 64)
        out += v[:32]
    return out + blake2b(v, t - 32 * r)


def _ror(v, n):
    return ((v >> n) | (v << (64 - n))) & _M


def _gb(v, a, b, c, d):
    v[a] = (v[a] + v[b] + 2 * (v[a] & _LO) * (v[b] & _LO)) & _M
    v[d] = _ror(v[d] ^ v[a], 32)
    v[c] = (v[c] + v[d] + 2 * (v[c] & _LO) * (v[d] & _LO)) & _M
    v[b] = _ror(v[b] ^ v[c], 24)
    v[a] = (v[a] + v[b] + 2 * (v[a] & _LO) * (v[b] & _LO)) & _M
    v[d] = _ror(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d] + 2 * (v[c] & _LO) * (v[d] & _LO)) & _M
    v[b] = _ror(v[b] ^ v[c], 63)


def _p(block, idx):
    """Argon2's permutation P on the 16 words of `block` at positions `idx`."""
    v = [block[i] for i in idx]
    for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                       (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
        _gb(v, a, b, c, d)
    for i, w in zip(idx, v):
        block[i] = w


def argon2_g(x, y):
    """Argon2's compression G (RFC 9106 sec. 3.5): Z = P_cols(P_rows(X xor Y)), result Z xor R."""
    r = [a ^ b for a, b in zip(x, y)]
    z = list(r)
    for row in range(8):
        _p(z, range(16 * row, 16 * row + 16))
    for col in range(8):
        _p(z, [2 * col + 16 * k + o for k in range(8) for o in (0, 1)])
    return [a ^ b for a, b in zip(z, r)]


def argon2_role(ds, msg, outlen):
    """Stands in for turboshake256(ds, msg, outlen) with Argon2id's function for that role."""
    if ds == ref.DS_H0:
        # p, T, m, t are common. Argon2 then has v and y where TSMH-1 has its algorithm id.
        assert msg[16:20] == ref.le32(ref.ALG_TSMH1)
        return blake2b(
            msg[:16] + ref.le32(ARGON2_VERSION) + ref.le32(ARGON2_TYPE_ID) + msg[20:], outlen)
    if ds == ref.DS_INIT:
        return h_prime(msg, outlen)
    if ds == ref.DS_ADDR:
        # Z = (r, l, s, m', t, y, counter), zero-padded to one block; addresses = G(0, G(0, Z)).
        assert len(msg) == 56 and msg[40:48] == ref.le64(ref.ALG_TSMH1)
        z = ref.block_from_bytes(
            msg[:40] + ref.le64(ARGON2_TYPE_ID) + msg[48:] + bytes(1024 - 56))
        zero = [0] * ref.WORDS
        return ref.block_to_bytes(argon2_g(zero, argon2_g(zero, z)))
    if ds == ref.DS_TAG:
        # TSMH-1 prefixes the tag length itself; H' does that internally.
        assert msg[:4] == ref.le32(outlen)
        return h_prime(msg[4:], outlen)
    raise AssertionError(f"unexpected role byte {ds:#x}")


def main():
    ref.turboshake256 = argon2_role
    ref.compress = argon2_g
    tag = ref.tsmh1(b"\x01" * 32, b"\x02" * 16, b"\x03" * 8, b"\x04" * 12, 32, 3, 4, 32)
    if tag != RFC9106_ARGON2ID_TAG:
        sys.exit("layout check FAILED: got " + tag.hex())
    print("Argon2id substitution reproduces the RFC 9106 sec. 5.3 tag: OK")


if __name__ == "__main__":
    main()
