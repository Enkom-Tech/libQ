"""Write the input script coder_kat.c runs through LaZer's coder.

Usage: coder_kat_input.py <tests/vectors/lazer_grandom_v0.txt>

Deterministic: every value comes from SHAKE-128 over a fixed label, from fixed edge values, or
from the masked message t that LaZer itself printed into lazer_grandom_v0.txt.
"""
import hashlib
import sys

Q = 12289
DEG = 64


def stream(label, n):
    return hashlib.shake_128(label.encode()).digest(n)


def uniform(label, bnd, npolys):
    """npolys polynomials uniform in [0, bnd), by 4-byte rejection-free reduction (bias is
    irrelevant here: these are codec inputs, not samples)."""
    raw = stream(label, 4 * DEG * npolys)
    vals = [int.from_bytes(raw[4 * i:4 * i + 4], "little") % bnd for i in range(DEG * npolys)]
    return [vals[DEG * i:DEG * (i + 1)] for i in range(npolys)]


def centered(label, half, npolys):
    raw = stream(label, 4 * DEG * npolys)
    vals = [int.from_bytes(raw[4 * i:4 * i + 4], "little") % (2 * half + 1) - half
            for i in range(DEG * npolys)]
    return [vals[DEG * i:DEG * (i + 1)] for i in range(npolys)]


def u(bnd, p):
    return "u %d %s" % (bnd, " ".join(map(str, p)))


def g(log2o, p):
    return "g %d %s" % (log2o, " ".join(map(str, p)))


def first_masked_message(path):
    t = []
    in_block = False
    for line in open(path):
        f = line.split()
        if not f:
            continue
        if f[0] == "maskmsg":
            if in_block:
                break
            in_block = True
        elif in_block and f[0] == "t":
            t.append([int(x) for x in f[2:]])
    assert len(t) == 8 and all(len(p) == DEG for p in t)
    return t


def edge_poly(log2o):
    """Values around every boundary of the split z = 2^(log2o+1)*z1 + z0."""
    ao = 1 << (log2o + 1)
    base = [0, 1, -1, ao // 2 - 1, ao // 2, -(ao // 2), -(ao // 2) - 1, ao - 1, ao, -ao,
            -ao + 1, ao + ao // 2, -(ao + ao // 2), 3 * ao, -3 * ao, 7 * ao + 5, -7 * ao - 5]
    return (base * 4)[:DEG]


out = []
t = first_masked_message(sys.argv[1])

# 1. anon_cred user_t.maskmsg: coder.enc_urandom(mod, t) on t = AR*r + AM*m (8 polys).
out.append("case maskmsg_t")
out += [u(Q, p) for p in t]
out.append("end")

# 2. anon_cred signer_t.sign: enc_bytes(tau_ 64 bytes), enc_grandom(165, s1), enc_grandom(165, s2).
#    log2o = ceil(log2(165 / 1.55)) = 7. s1, s2 values: centered, |z| <= 6 * 165.
tau = stream("lazer coder kat tau", 64).hex()
out.append("case blindsig")
out.append("bytes " + tau)
out += [g(7, p) for p in centered("lazer coder kat s1", 990, 8)]
out += [g(7, p) for p in centered("lazer coder kat s2", 990, 8)]
out.append("end")

# 3. Split boundaries at several widths, each case its own encoding.
for log2o in (0, 1, 7, 12, 23):
    out.append("case gedge_%d" % log2o)
    out.append(g(log2o, edge_poly(log2o)))
    out.append("end")

# 4. Non-byte-aligned seams: Gaussian polys leave the bit offset mid-byte, then uniform polys
#    with several bit widths (bit_length of 5, 4096, 12289, 2^20 + 7) follow.
out.append("case mixed_seams")
out.append(g(7, centered("lazer coder kat mix g0", 700, 1)[0]))
out.append(u(5, uniform("lazer coder kat mix u5", 5, 1)[0]))
out.append(g(1, centered("lazer coder kat mix g1", 9, 1)[0]))
out.append(u(4096, uniform("lazer coder kat mix u4096", 4096, 1)[0]))
out.append(g(0, centered("lazer coder kat mix g2", 4, 1)[0]))
out.append(u(Q, uniform("lazer coder kat mix uq", Q, 1)[0]))
out.append(u((1 << 20) + 7, uniform("lazer coder kat mix u20", (1 << 20) + 7, 1)[0]))
out.append(g(12, centered("lazer coder kat mix g3", 30000, 1)[0]))
out.append("end")

# 5. Uniform extremes: 0 and bnd - 1 everywhere.
out.append("case uextremes")
out.append(u(Q, [0, Q - 1] * 32))
out.append(u(2, [1, 0] * 32))
out.append("end")

# 6. Decoder: what LaZer rejects and what it accepts.
# a 14-bit field holding 12289 (= bnd) as the first coefficient, rest zero, then the pad bit
def u_field_poly_hex(first):
    bits = [(first >> k) & 1 for k in range(14)] + [0] * (14 * 63) + [1]
    bits += [0] * (-len(bits) % 8)
    return bytes(sum(bits[8 * i + k] << k for k in range(8)) for i in range(len(bits) // 8)).hex()


for name, first in (("u_eq_bnd", Q), ("u_max_field", (1 << 14) - 1), ("u_bnd_minus_1", Q - 1)):
    out.append("dcase %s %s" % (name, u_field_poly_hex(first)))
    out.append("du %d" % Q)
    out.append("dend")

zero_poly = u_field_poly_hex(0)
body = zero_poly[:-2]  # 112 bytes of fields, without the pad byte
for name, tail in (("pad_ok", "01"), ("pad_missing_one", "00"), ("pad_high_bit", "03"),
                   ("pad_then_trailing", "01ffee")):
    out.append("dcase %s %s" % (name, body + tail))
    out.append("du %d" % Q)
    out.append("dend")

# bytes cannot follow a mid-byte offset: coder_dec_bytes returns 1. The Gaussian poly reads
# 3 bits for its first coefficient (unary "10", z0 "0") and 2 for each other one: 129 bits.
out.append("dcase bytes_mid_byte %s" % ("01" + "00" * 19))
out.append("dg 0")
out.append("dbytes 2")
out.append("dend")

print("\n".join(out))
