#!/usr/bin/env python3
"""Independent reference implementation of TSMH-1 (lib-q-pwhash).

Written from the specification (docs/adr/tsmh-1-memory-hard-password-kdf.md), NOT ported from the
Rust source, so that the Rust known-answer tests compare two separately written implementations.
Pure Python 3, standard library only, with its own Keccak-p[1600, 12] and TurboSHAKE256. It is
slow (a pure-Python permutation) and is meant only for the small KAT parameter sets.

    python3 tsmh1_ref.py           # TurboSHAKE256 self-test (4 vectors), then every KAT tag
    python3 tsmh1_ref.py --rust    # the same KAT table as Rust source for tests/kat.rs
"""
import sys

# ---------------------------------------------------------------- Keccak-p[1600, 12] ----------
_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
# Rotation offsets r[x][y] (FIPS 202 table 2).
_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
_M = (1 << 64) - 1


def _rol(v, n):
    return ((v << n) | (v >> (64 - n))) & _M if n else v


def keccak_p12(a):
    """Keccak-p[1600, 12] on lanes a[x + 5y]: the LAST 12 rounds (12..23) of Keccak-f[1600]."""
    for rnd in range(12, 24):
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(a[x + 5 * y], _ROT[x][y])
        a = [
            b[i] ^ ((~b[(i % 5 + 1) % 5 + 5 * (i // 5)]) & b[(i % 5 + 2) % 5 + 5 * (i // 5)])
            for i in range(25)
        ]
        a[0] ^= _RC[rnd]
    return a


def turboshake256(ds, msg, outlen):
    """TurboSHAKE256 (RFC 9861): rate 136 bytes, domain byte ds in 0x01..=0x7F."""
    assert 0x01 <= ds <= 0x7F
    rate = 136
    data = bytearray(msg) + bytes([ds])
    data += bytes((-len(data)) % rate)
    data[-1] ^= 0x80
    st = [0] * 25
    for off in range(0, len(data), rate):
        for i in range(rate // 8):
            st[i] ^= int.from_bytes(data[off + 8 * i: off + 8 * i + 8], "little")
        st = keccak_p12(st)
    out = bytearray()
    while True:
        out += b"".join(st[i].to_bytes(8, "little") for i in range(rate // 8))
        if len(out) >= outlen:
            return bytes(out[:outlen])
        st = keccak_p12(st)


# ---------------------------------------------------------------- TSMH-1 ----------------------
ALG_TSMH1 = 0x01
DS_H0, DS_INIT, DS_G, DS_ADDR, DS_TAG = 0x50, 0x51, 0x52, 0x53, 0x54
SYNC_POINTS = 4
WORDS = 128  # 64-bit words per 1024-byte block


def le32(v):
    return v.to_bytes(4, "little")


def le64(v):
    return v.to_bytes(8, "little")


def block_from_bytes(b):
    return [int.from_bytes(b[8 * i: 8 * i + 8], "little") for i in range(WORDS)]


def block_to_bytes(w):
    return b"".join(x.to_bytes(8, "little") for x in w)


def compress(x, y):
    """G(X, Y) = TS(0x52, X xor Y, 1024) xor X xor Y."""
    r = [a ^ b for a, b in zip(x, y)]
    z = block_from_bytes(turboshake256(DS_G, block_to_bytes(r), 1024))
    return [a ^ b for a, b in zip(z, r)]


def reference_index(r, s, idx, seg, q, j1, same_lane):
    """Argon2's index mapping (RFC 9106 sec. 3.4.1.2), unchanged."""
    if r == 0:
        if s == 0:
            area = idx - 1
        elif same_lane:
            area = s * seg + idx - 1
        else:
            area = s * seg - (1 if idx == 0 else 0)
    else:
        if same_lane:
            area = q - seg + idx - 1
        else:
            area = q - seg - (1 if idx == 0 else 0)
    x = (j1 * j1) >> 32
    rel = area - 1 - ((area * x) >> 32)
    begin = 0 if r == 0 or s == SYNC_POINTS - 1 else (s + 1) * seg
    return (begin + rel) % q


def tsmh1(password, salt, secret, context, m_kib, t, p, tag_len):
    h0 = turboshake256(
        DS_H0,
        le32(p) + le32(tag_len) + le32(m_kib) + le32(t) + le32(ALG_TSMH1)
        + le32(len(password)) + password + le32(len(salt)) + salt
        + le32(len(secret)) + secret + le32(len(context)) + context,
        64,
    )
    m_blocks = (m_kib // (SYNC_POINTS * p)) * (SYNC_POINTS * p)
    q = m_blocks // p
    seg = q // SYNC_POINTS
    mem = [[None] * q for _ in range(p)]
    for lane in range(p):
        for j in (0, 1):
            mem[lane][j] = block_from_bytes(
                turboshake256(DS_INIT, h0 + le32(j) + le32(lane), 1024))

    for r in range(t):
        for s in range(SYNC_POINTS):
            for lane in range(p):
                indep = r == 0 and s < SYNC_POINTS // 2
                state = {"counter": 0, "addr": None}

                def next_addr():
                    state["counter"] += 1
                    state["addr"] = block_from_bytes(turboshake256(
                        DS_ADDR,
                        le64(r) + le64(lane) + le64(s) + le64(m_blocks) + le64(t)
                        + le64(ALG_TSMH1) + le64(state["counter"]),
                        1024))

                start = 0
                if r == 0 and s == 0:
                    start = 2
                    if indep:
                        next_addr()
                for idx in range(start, seg):
                    j = s * seg + idx
                    prev = j - 1 if j > 0 else q - 1
                    if indep:
                        if idx % WORDS == 0:
                            next_addr()
                        rand = state["addr"][idx % WORDS]
                    else:
                        rand = mem[lane][prev][0]
                    j1, j2 = rand & 0xFFFFFFFF, rand >> 32
                    ref_lane = lane if (r == 0 and s == 0) else j2 % p
                    ref_idx = reference_index(r, s, idx, seg, q, j1, ref_lane == lane)
                    new = compress(mem[lane][prev], mem[ref_lane][ref_idx])
                    if r > 0:
                        new = [a ^ b for a, b in zip(new, mem[lane][j])]
                    mem[lane][j] = new

    c = mem[0][q - 1]
    for lane in range(1, p):
        c = [a ^ b for a, b in zip(c, mem[lane][q - 1])]
    return turboshake256(DS_TAG, le32(tag_len) + block_to_bytes(c), tag_len)


# ---------------------------------------------------------------- vectors ---------------------
# (name, password, salt, secret, context, m_kib, t, p, tag_len)
KATS = [
    ("min_memory", b"password", b"somesaltsomesalt", b"", b"kat", 8, 1, 1, 32),
    # Same inputs as the RFC 9106 sec. 5.3 Argon2id vector, with X used as the context label.
    ("rfc9106_shape", b"\x01" * 32, b"\x02" * 16, b"\x03" * 8, b"\x04" * 12, 32, 3, 4, 32),
    ("data_dependent_two_passes", b"correct horse battery staple", b"\xA5" * 32, b"",
     b"kat.two-pass", 64, 2, 1, 32),
    ("memory_rounded_down", b"pw", b"\x00" * 16, b"\x11" * 64, b"kat.round", 37, 2, 2, 48),
    ("long_password_64_byte_tag", bytes(range(200)), bytes(range(64)), b"",
     b"kat.long", 16, 1, 1, 64),
    ("empty_password", b"", b"\x5A" * 16, b"", b"kat.empty", 24, 1, 3, 16),
    ("two_address_blocks", b"address counter", b"\x3C" * 16, b"", b"kat.addr", 1024, 1, 1, 32),
]

# RFC 9861 sec. 5: TurboSHAKE256(M = empty, D = 0x1F), first 64 bytes.
_RFC9861_TS256_EMPTY_64 = bytes.fromhex(
    "367A329DAFEA871C7802EC67F905AE13C57695DC2C6663C61035F59A18F8E7DB"
    "11EDC0E12E91EA60EB6B32DF06DD7F002FBAFABB6E13EC1CC20D995547600DB0")


# RFC 9861 sec. 5: TurboSHAKE256(M = empty, D = 0x1F, 10032 bytes), last 32 bytes. 74 squeeze blocks.
_RFC9861_TS256_EMPTY_TAIL = bytes.fromhex(
    "ABEFA11630C661269249742685EC082F207265DCCF2F43534E9C61BA0C9D1D75")
# TurboSHAKE256(M = ptn(17^2) and ptn(17^3), D = 0x07), first 64 bytes: 3 and 37 absorb blocks.
# These two are the domain-0x07 vectors in lib-q-sha3/tests/data/turboshake/turboshake256_7.blb,
# a byte-for-byte copy of RustCrypto's `turboshake` test data (see the PROVENANCE.md next to it).
_TS256_D07_PTN = {
    17 ** 2: bytes.fromhex(
        "C52174ABF28295E15DFB37B946AC36BD3A6BCC98C074FC25199E0530425CC5ED"
        "D4DFD43DC3E7E6491A13179830C3C750C9237E83FD9A3FEC4603FF57E4222EF2"),
    17 ** 3: bytes.fromhex(
        "62A5A0BFF06426D71A7A3E9E3F2FD6E252FF3FC188A6A536ECA45A49A3437CB3"
        "BC3A0F8149C850E6E7F4747A70627FD2303041C6C33630F943AD92F8E1FF4390"),
}


def ptn(n):
    """RFC 9861 sec. 5: the pattern 00 01 .. FA repeated, truncated to n bytes."""
    return bytes(i % 251 for i in range(n))


def self_test():
    checks = [
        ("empty message", turboshake256(0x1F, b"", 64), _RFC9861_TS256_EMPTY_64),
        ("empty message, 10032-byte output tail",
         turboshake256(0x1F, b"", 10032)[-32:], _RFC9861_TS256_EMPTY_TAIL),
    ]
    checks += [(f"D=0x07 ptn({n})", turboshake256(0x07, ptn(n), 64), want)
               for n, want in _TS256_D07_PTN.items()]
    for name, got, want in checks:
        if got != want:
            sys.exit(f"TurboSHAKE256 self-test FAILED ({name}): {got.hex()}")
    print(f"TurboSHAKE256 self-test, {len(checks)} vectors (single and multi-block): OK",
          file=sys.stderr)


def main(argv):
    self_test()
    rows = [(k, tsmh1(*k[1:]).hex().upper()) for k in KATS]
    if "--rust" in argv:
        for k, tag in rows:
            name, pw, salt, sec, ctx, m, t, p, _tl = k
            print("    Kat {")
            print(f'        name: "{name}",')
            for fld, val in (("password", pw), ("salt", salt), ("secret", sec), ("context", ctx)):
                print(f'        {fld}: "{val.hex().upper()}",')
            print(f"        m_kib: {m},\n        t: {t},\n        p: {p},")
            print(f'        tag: "{tag}",')
            print("    },")
    else:
        for k, tag in rows:
            print(k[0], tag)


if __name__ == "__main__":
    main(sys.argv[1:])
