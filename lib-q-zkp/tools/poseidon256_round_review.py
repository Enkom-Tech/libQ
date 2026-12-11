#!/usr/bin/env python3
"""Poseidon-256 over GF(p^2) round-count review (membership freeze gate, obligation O1).

Instance: x^5 S-box, width t = 7, R_F = 8 full + R_P = 60 partial rounds, over
Complex<Mersenne31> = GF(p^2), p = 2^31 - 1; sponge rate 2 / capacity 5 / 5-cell digest.

Run: `python3 poseidon256_round_review.py` (pure Python 3, no dependencies). Exit status 0 only if
every reproduction check and every structural check passes. The write-up that quotes this output is
`lib-q-zkp/docs/poseidon256-gfp2-round-count-review.md`.

Four parts:
  A. Rebuild the instance from its definition (Cauchy matrix, SHAKE256 round constants) and anchor
     it to the Rust crate through the known-answer values in `lib-q-poseidon/tests/kat_tests.rs`.
  B. Structural checks on the fixed matrix and constants (MDS, subspace trails, partial-round
     rank growth, constants off the subfield), and the matrix-image budgets of the adaptive-matrix
     constructions (ePrint 2026/1579, 2026/1760, 2026/1901).
  C. Reproduce published numbers from the papers before using their formulas:
     2026/1905 Tables 2 and 3, 2026/1692 Table 1, 2026/1792 Table C.1, 2026/1931 Table 5.
  D. Apply the cost models to this instance and derive the minimum R_P per criterion.

All costs are log2 of field operations. Nothing here is a proof; it is arithmetic on published
cost models, and the tier it feeds stays RED until a human cryptographer signs it off.
"""
import hashlib
import itertools
import math
import sys

log2 = math.log2

P = (1 << 31) - 1
T, ALPHA, R_F, R_P = 7, 5, 8, 60
RATE, CAPACITY, DIGEST = 2, 5, 5
LOG2_Q = 2 * log2(P)  # GF(p^2)
SEED_256 = b"Poseidon256_Mersenne31_v1_w7"
SEED_128 = b"Poseidon128_Mersenne31_v1_w5"
KOALABEAR = 2130706433

FAILURES = []


def check(name, ok, detail=""):
    print(f"  [{'ok' if ok else 'FAIL'}] {name}{(' -- ' + detail) if detail else ''}")
    if not ok:
        FAILURES.append(name)


# --------------------------------------------------------------------------------------------
# A. The instance, rebuilt from its definition
# --------------------------------------------------------------------------------------------


def inv(a):
    return pow(a % P, P - 2, P)


def cauchy_mds(n):
    """`lib-q-poseidon/src/constants.rs::cauchy_mds`: M[i][j] = 1 / (x_i + y_j), x_i = i + 1,
    y_j = n + j + 1. Entries lie in the base field GF(p)."""
    return [[inv((i + 1) + (n + j + 1)) for j in range(n)] for i in range(n)]


def round_constants(seed, count):
    """`generate_round_constants`: SHAKE256(seed), 8 bytes per constant, two LE u32 mod p."""
    raw = hashlib.shake_256(seed).digest(8 * count)
    out = []
    for i in range(count):
        re = int.from_bytes(raw[8 * i : 8 * i + 4], "little") % P
        im = int.from_bytes(raw[8 * i + 4 : 8 * i + 8], "little") % P
        out.append((re, im))
    return out


def c_add(a, b):
    return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)


def c_mul(a, b):  # i^2 = -1
    return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)


def c_pow5(a):
    a2 = c_mul(a, a)
    return c_mul(c_mul(a2, a2), a)


def permute(state, mds, rc, n, full, partial):
    """`PoseidonPermutation::permute`: constants, then S-box, then matrix, in every round."""
    idx = 0

    def one_round(st, is_full):
        nonlocal idx
        st = [c_add(st[i], rc[idx + i]) for i in range(n)]
        idx += n
        if is_full:
            st = [c_pow5(x) for x in st]
        else:
            st[0] = c_pow5(st[0])
        return [
            (
                sum(mds[i][j] * st[j][0] for j in range(n)) % P,
                sum(mds[i][j] * st[j][1] for j in range(n)) % P,
            )
            for i in range(n)
        ]

    for _ in range(full // 2):
        state = one_round(state, True)
    for _ in range(partial):
        state = one_round(state, False)
    for _ in range(full // 2):
        state = one_round(state, True)
    return state


def sponge_hash_first(inp, mds, rc, n, rate, full, partial):
    """`SpongeState`: add into the rate, permute on a full block, 10*1 padding, permute."""
    state = [(0, 0)] * n
    absorbed = 0
    for x in inp:
        state[absorbed] = c_add(state[absorbed], x)
        absorbed += 1
        if absorbed >= rate:
            state = permute(state, mds, rc, n, full, partial)
            absorbed = 0
    state[absorbed] = c_add(state[absorbed], (1, 0))
    if absorbed + 1 < rate:
        state[rate - 1] = c_add(state[rate - 1], (1, 0))
    return permute(state, mds, rc, n, full, partial)[0]


def part_a():
    print("A. Instance rebuilt from its definition, anchored to lib-q-poseidon KATs")
    m7, rc7 = cauchy_mds(7), round_constants(SEED_256, 476)
    m5, rc5 = cauchy_mds(5), round_constants(SEED_128, 320)
    got = sponge_hash_first([(0, 0), (0, 0)], m7, rc7, 7, 2, 8, 60)
    check("Poseidon256.hash([0,0])[0] == KAT_ZEROS_256", got == (284805478, 447069445), str(got))
    got = permute([(k, 0) for k in range(1, 6)], m5, rc5, 5, 8, 56)
    want = [
        (1256535900, 1878638418),
        (889451214, 854685520),
        (1479030052, 1491237636),
        (466803534, 2090751667),
        (1517770422, 1347436791),
    ]
    check("Poseidon128 permutation([1..5]) == PERM_KAT_128 (same code path, width 5)", got == want)
    return m7, rc7


# --------------------------------------------------------------------------------------------
# B. Structural checks on the fixed matrix and constants
# --------------------------------------------------------------------------------------------


def identity(n):
    return [[int(i == j) for j in range(n)] for i in range(n)]


def mat_mul(a, b):
    n = len(a)
    return [[sum(a[i][k] * b[k][j] for k in range(n)) % P for j in range(n)] for i in range(n)]


def det(m):
    m = [row[:] for row in m]
    n, d = len(m), 1
    for c in range(n):
        piv = next((r for r in range(c, n) if m[r][c]), None)
        if piv is None:
            return 0
        if piv != c:
            m[c], m[piv] = m[piv], m[c]
            d = -d
        d = d * m[c][c] % P
        ic = inv(m[c][c])
        for r in range(c + 1, n):
            f = m[r][c] * ic % P
            if f:
                m[r] = [(x - f * y) % P for x, y in zip(m[r], m[c])]
    return d % P


def rank(rows):
    m = [r[:] for r in rows]
    rk, cols = 0, len(m[0])
    for c in range(cols):
        piv = next((r for r in range(rk, len(m)) if m[r][c]), None)
        if piv is None:
            continue
        m[rk], m[piv] = m[piv], m[rk]
        ic = inv(m[rk][c])
        for r in range(len(m)):
            if r != rk and m[r][c]:
                f = m[r][c] * ic % P
                m[r] = [(x - f * y) % P for x, y in zip(m[r], m[rk])]
        rk += 1
    return rk


def charpoly(m):
    """Faddeev-LeVerrier; monic coefficients, highest degree first. Needs n < p."""
    n = len(m)
    coeffs, mk = [1], [[0] * n for _ in range(n)]
    for k in range(1, n + 1):
        shifted = [[(mk[i][j] + (coeffs[-1] if i == j else 0)) % P for j in range(n)] for i in range(n)]
        mk = mat_mul(m, shifted)
        coeffs.append(-sum(mk[i][i] for i in range(n)) * inv(k) % P)
    return coeffs


def poly_rem(a, f):
    """a mod f over GF(p); polynomials are lists, highest degree first, f monic."""
    a = a[:]
    while len(a) >= len(f):
        c = a[0]
        if c:
            for i in range(len(f)):
                a[i] = (a[i] - c * f[i]) % P
        a.pop(0)
    return a


def poly_mulmod(a, b, f):
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] = (out[i + j] + x * y) % P
    return poly_rem(out, f)


def poly_powmod(base, e, f):
    result, base = [1], poly_rem(base, f)
    while e:
        if e & 1:
            result = poly_mulmod(result, base, f)
        base = poly_mulmod(base, base, f)
        e >>= 1
    return result


def poly_gcd(a, b):
    """Monic gcd over GF(p)."""

    def strip(x):
        while x and x[0] == 0:
            x = x[1:]
        return x

    a, b = strip(a), strip(b)
    while b:
        lead = inv(b[0])
        b = [c * lead % P for c in b]
        a, b = b, strip(poly_rem(a, b)) if len(a) >= len(b) else strip(a)
    return a


def factor_degrees(f):
    """Distinct-degree split of a monic squarefree f over GF(p): {k: degree of the product of the
    irreducible factors of degree k}. f is irreducible iff the result is {deg f: deg f}."""
    n, out = len(f) - 1, {}
    h, rest = [1, 0], f
    for k in range(1, n + 1):
        if len(rest) - 1 < k:
            break
        h = poly_powmod(h, P, f)  # x^(p^k) mod f
        diff = [0] * (n - len(h)) + h
        diff[-2] = (diff[-2] - 1) % P  # x^(p^k) - x
        g = poly_gcd(rest, diff)
        if len(g) > 1:
            out[k] = len(g) - 1
            quo, rem = [], rest[:]
            while len(rem) >= len(g):  # exact division by the monic g
                c = rem[0]
                quo.append(c)
                for i in range(len(g)):
                    rem[i] = (rem[i] - c * g[i]) % P
                rem.pop(0)
            rest = quo
    return out


def krylov_ranks(m, n):
    """Rank of [e0, M e0, ..., M^k e0] for k = 0..n-1."""
    v, rows, ranks = [1] + [0] * (n - 1), [], []
    for _ in range(n):
        rows.append(v)
        ranks.append(rank(rows))
        v = [sum(m[i][j] * v[j] for j in range(n)) % P for i in range(n)]
    return ranks


def mat_inv(m):
    n = len(m)
    a = [row[:] + [int(i == j) for j in range(n)] for i, row in enumerate(m)]
    for c in range(n):
        piv = next(r for r in range(c, n) if a[r][c])
        a[c], a[piv] = a[piv], a[c]
        ic = inv(a[c][c])
        a[c] = [x * ic % P for x in a[c]]
        for r in range(n):
            if r != c and a[r][c]:
                f = a[r][c]
                a[r] = [(x - f * y) % P for x, y in zip(a[r], a[c])]
    return [row[n:] for row in a]


def leading_coefficients_never_vanish(m, n, full, partial):
    """Follow the leading coefficient of every state coordinate, as a polynomial in X, for the
    input line a + X e0. It depends on the matrix only, not on a or the round constants. If it is
    nonzero in every coordinate after every round, the degree is exactly alpha^rounds: the degree
    the cost models use is the true degree for this matrix, not an overestimate."""
    lead = [1] + [0] * (n - 1)
    for r in range(full + partial):
        is_full = r < full // 2 or r >= full // 2 + partial
        powed = [pow(x, ALPHA, P) for x in lead] if is_full else [pow(lead[0], ALPHA, P)] + [0] * (n - 1)
        lead = [sum(m[i][j] * powed[j] for j in range(n)) % P for i in range(n)]
        if not all(lead):
            return False
    return True


def part_b(m, rc):
    print("\nB. Structural checks on the fixed matrix and constants")
    n = T
    minors = zero = 0
    for k in range(1, n + 1):
        for rows in itertools.combinations(range(n), k):
            for cols in itertools.combinations(range(n), k):
                minors += 1
                if det([[m[r][c] for c in cols] for r in rows]) == 0:
                    zero += 1
    check(f"MDS: all {minors} square minors nonzero (so also over GF(p^2))", zero == 0, f"{zero} zero")
    symmetric = all(m[i][j] == m[j][i] for i in range(n) for j in range(n))
    check("matrix is symmetric (Hankel: entry depends on i + j only)", symmetric)

    # Self-test of the factorisation routine: 7 divides p - 1 and 7 is not a 7th power mod p, so
    # x^7 - 7 is irreducible, while x^7 - 3^7 has the root 3 and x^7 - 1 splits completely.
    def binomial7(a):
        return [1, 0, 0, 0, 0, 0, 0, (-a) % P]

    selftest = (
        pow(7, (P - 1) // 7, P) != 1
        and factor_degrees(binomial7(7)) == {7: 7}
        and factor_degrees(binomial7(1)) == {1: 7}
        and factor_degrees(binomial7(pow(3, 7, P))).get(1, 0) >= 1
    )
    check("factorisation routine self-test (x^7 - 7 irreducible, x^7 - 1 splits)", selftest)

    # Sufficient condition of GRS21 (ePrint 2020/500) as used by the Poseidon2 generator and the
    # 2026 Initiative verifier: characteristic polynomial of M^i irreducible for i = 1..2t.
    # INFORMATIONAL: when it fails, the exact conditions below decide.
    pattern = factor_degrees(charpoly(m))
    reducible, mi = [], identity(n)
    for i in range(1, 4 * n + 1):
        mi = mat_mul(mi, m)
        if factor_degrees(charpoly(mi)) != {n: n}:
            reducible.append(i)
    print(f"  [info] char. polynomial of M over GF(p): irreducible-factor degrees {pattern} (degree: total)")
    verdict = "holds" if not reducible else f"DOES NOT HOLD (reducible for {len(reducible)} of {4 * n} powers checked)"
    print(f"  [info] GRS21 SUFFICIENT condition (char. polynomial of M^i irreducible): {verdict}")

    # Exact conditions for one S-box per partial round, at coordinate 0.
    #   inactive trails:  K_r(M) = {v : (M^j v)_0 = 0 for j < r} = span{e0, M^T e0, ...}^perp.
    #                     K_t(M) = {0} means no subspace stays inactive for ever, and rank growth
    #                     1, 2, ..., t means the finite trails are the shortest any matrix allows
    #                     (2026/1579 Sec. 2.4: dim K_r = t - r).
    #   active trails:    a subspace that contains e0 and is M-invariant contains
    #                     span{e0, M e0, ...}; if that is everything, there is none.
    #   mixed patterns:   M[0][0] != 0, so the image of a subspace containing e0 is never inside
    #                     e0^perp; an active step is followed by an active step, which reduces
    #                     every pattern to the two cases above.
    # Ranks do not change under field extension, so the conclusions hold over GF(p^2).
    # The same tests on M^r (r up to 4t) are Algorithm 3 of GRS21 specialised to s = 1.
    mt = [[m[j][i] for j in range(n)] for i in range(n)]
    ranks_t = krylov_ranks(mt, n)
    check(
        "no infinite inactive trail, and maximal rank growth: dim K_r(M) = t - r for r = 1..7",
        ranks_t == list(range(1, n + 1)),
        f"ranks of span{{e0, M^T e0, ...}}: {ranks_t}",
    )
    cyclic = krylov_ranks(m, n)[-1] == n
    check("no invariant subspace containing e0: span{e0, M e0, ..., M^6 e0} is everything", cyclic)
    check("M[0][0] != 0 (an active step cannot be followed by an inactive one)", m[0][0] != 0)
    bad, mi, mti = [], identity(n), identity(n)
    for i in range(1, 4 * n + 1):
        mi, mti = mat_mul(mi, m), mat_mul(mti, mt)
        if krylov_ranks(mi, n)[-1] != n or krylov_ranks(mti, n)[-1] != n:
            bad.append(i)
    check(
        f"same two rank tests for M^r, r = 1..{4 * n} (GRS21 Algorithms 1-3 at s = 1)",
        not bad,
        f"fails at r = {bad}" if bad else "",
    )

    check("476 round constants, none zero", len(rc) == 476 and all(c != (0, 0) for c in rc))
    # x -> x^5 maps the GF(p)-line through beta to the line through beta^5; the line is fixed when
    # beta^4 lies in GF(p): the real line, the imaginary line, and the two diagonals. With zero
    # constants each beta * GF(p)^7 would be invariant. A constant on none of the four lines breaks
    # all four at once (beta = 1 is the subfield GF(p)^7).
    on_line = sum(1 for re, im in rc if re == 0 or im == 0 or re == im or (re + im) % P == 0)
    check(
        "no round constant on a GF(p)-line fixed by x^5 (re = 0, im = 0, re = +-im): subfield cosets not invariant",
        on_line == 0,
        f"{on_line}/476 on a line",
    )
    check("round constants pairwise distinct", len(set(rc)) == len(rc))

    # 2026/1579 Eq. (16) cancels the constant part before the last S-box layer of the full-round
    # prefix: M eps = -c, with eps supported on a PROPER subset of the coordinates. For a fixed
    # matrix that needs a zero coordinate in M^-1 c, a relation between matrix and constants.
    minv = mat_inv(m)
    with_zero = 0
    for r in range(R_F + R_P):
        c = rc[r * n : (r + 1) * n]
        pre = [
            (sum(minv[i][j] * c[j][0] for j in range(n)) % P, sum(minv[i][j] * c[j][1] for j in range(n)) % P)
            for i in range(n)
        ]
        with_zero += any(x == (0, 0) for x in pre)
    check(
        "M^-1 c(r) has no zero coordinate for any round r (the constant-cancellation step of 2026/1579 has no solution)",
        with_zero == 0,
        f"{with_zero}/{R_F + R_P} rounds with a zero coordinate",
    )
    check(
        "univariate degree along e0 is exactly alpha^r after every round (leading coefficients never vanish)",
        leading_coefficients_never_vanish(m, n, R_F, R_P),
    )

    print("  Matrix-image budgets of the adaptive-matrix constructions (would the DIRECT construction")
    print("  fit a 7x7 matrix at 4 + 60 + 4 rounds, were the matrix chosen maliciously?):")
    r_f = R_F // 2
    lhs = R_P + T * (r_f + 1)
    fits = lhs <= T * T
    print(f"    2026/1901 Poseidon backdoor, Eq. (6): R_P + t(R_f + 1) <= t^2  ->  {lhs} <= {T * T}: {fits}")
    blocks = (R_F + R_P) // 2
    fits = blocks + 2 <= T
    print(f"    2026/1760 midpoint reset: L + 2 <= t, L = {blocks} two-round blocks  ->  {blocks + 2} <= {T}: {fits}")
    for k in (1, 2, 3):
        fits = r_f * (k + 1) <= T
        print(f"    2026/1579 Slipway, CICO-{k}: R_f(k + 1) <= t  ->  {r_f * (k + 1)} <= {T}: {fits}")
    check(
        "none of the three direct constructions fits (the papers do not rule out other constructions)",
        lhs > T * T and blocks + 2 > T and r_f * 2 > T,
    )


# --------------------------------------------------------------------------------------------
# Cost models (log2 of field operations)
# --------------------------------------------------------------------------------------------


def m_log(n_log):
    """M(n) = n log n log log n (polynomial multiplication), 2026/1905 Sec. 3.1."""
    return n_log + log2(n_log) + log2(log2(n_log))


def c_uni(d_log, q_log):
    """Univariate root finding, d log d (log d + log q) log log d:
    2025/1920 Eq. (1), 2026/1792 Sec. 2.3."""
    if d_log <= 2:
        return d_log
    return d_log + log2(d_log) + log2(d_log + q_log) + log2(log2(d_log))


def c_cz(d_log, q_log):
    """Cantor-Zassenhaus as costed in 2026/1692 Sec. 6.1: d^2 log q."""
    return 2 * d_log + log2(q_log)


def c_sycz2(d_log, q_log):
    """Sylvester resultant + Cantor-Zassenhaus for k = 2, 2026/1692 Sec. 6.2: d^4 log q."""
    return 4 * d_log + log2(q_log)


def c_fglm(di_log, omega):
    """Change of ordering, D_I^omega: 2026/1905 Eq. (4)."""
    return omega * di_log


def c_eval_interp(di_log, delta_log):
    """Evaluation-interpolation resultant, D_I M(delta) log delta: 2026/150 as costed in 2026/1905."""
    return di_log + m_log(delta_log) + log2(delta_log)


def c_guess_gcd(q_log, delta_log):
    """Guess one variable, take a GCD, q M(delta) log delta: 2026/150 as costed in 2026/1905."""
    return q_log + m_log(delta_log) + log2(delta_log)


def c_villard(di_log, delta_log, omega):
    """Modified Villard resultant, delta^(1 - 1/omega) M(D_I) log D_I: 2026/1905 Eq. (1)."""
    return (1 - 1 / omega) * delta_log + m_log(di_log) + log2(di_log)


def c_res2(alpha, rf, rp, skip_full=1, skip_partial=0):
    """2026/1905 Sec. 6 designer-side bound: omega = 2, no log factors, one full round skipped."""
    return log2(alpha) * (2.5 * (rf - skip_full) + 1.5 * (rp - skip_partial))


def log2_binom(top_log, k):
    """log2 C(N, k) for N = 2^top_log (N may be astronomically large), k small."""
    if top_log < 50:
        return log2(math.comb(int(round(2**top_log)), k))
    return k * top_log - log2(math.factorial(k))


def log2_sum(*logs):
    hi = max(logs)
    return hi + log2(sum(2 ** (x - hi) for x in logs))


def c_gb(equations, nvars, omega=2):
    """F4/F5 under the Macaulay bound, C(1 + sum(delta_i), n)^omega: 2026/1792 Sec. 2.3.
    `equations` is a list of (how many, log2 degree)."""
    total = log2_sum(0.0, *[log2(mult) + d for mult, d in equations if mult > 0])
    return omega * log2_binom(total, nvars)


def model_1792(model, alpha, t, c, d, rf, rfp, rp, omega=2):
    """2026/1792 Sec. 4.1 attack models 2-5 for a CICO problem with c input and d output
    constraints; Ec = t - (c + d) extra constraints; rf / rfp full rounds before / after the
    partial rounds. Returns None below the model's own floor."""
    la, ec = log2(alpha), t - (c + d)
    if ec <= 0:
        return None
    if model == 2:  # forward + substitution + linear trail
        if rp < ec:
            return None
        return min(
            c_gb([(t, la * (rf + tau)), (d, la * (rfp + rp - tau - ec))], t + d, omega)
            for tau in range(0, rp - ec + 1)
        )
    if model == 3:  # forward + substitution + nonlinear trail
        if rp < 2 * ec + 1:
            return None
        return min(
            c_gb([(t, la * (rf + tau)), (ec, la), (d, la * (rfp + rp - tau - 2 * ec))], 2 * t - c, omega)
            for tau in range(0, rp - 2 * ec)
        )
    if model == 4:  # forward, no substitution, linear trail
        if rp < ec:
            return None
        return c_gb([(d, la * (rf + rfp + rp - ec)), (ec, la * rf)], t - c, omega)
    if model == 5:  # forward, no substitution, nonlinear trail
        if rp < 2 * ec + 1:
            return None
        return c_gb([(d, la * (rf + rfp + rp - 2 * ec)), (ec, la * (rf + 1))], t - c, omega)
    raise ValueError(model)


def designers_round_numbers(p_bits, log2_p, t, alpha, m_sec, margin=True, blind_to_field=False):
    """Round-number search of the Poseidon / Poseidon2 reference scripts (`sat_inequiv_alpha`),
    the method 2026/1931 Table 5 was generated with. `blind_to_field` replaces min(M, n) by M:
    it asks for M bits against the degree-based attacks whatever the field size."""
    la = log2(alpha)
    n_eff = m_sec if blind_to_field else min(m_sec, p_bits)
    logp_eff = m_sec if blind_to_field else min(m_sec, log2_p)
    half_eff = m_sec if blind_to_field else log2_p / 2
    best = None
    for rp in range(1, 400):
        for rf in range(4, 40, 2):
            rf1 = 6 if m_sec <= math.floor(log2_p - (alpha - 1) / 2) * (t + 1) else 10
            rf2 = 1 + math.ceil(n_eff / la) + math.ceil(math.log(t, alpha)) - rp
            rf3 = logp_eff / la - rp
            rf4 = t - 1 + min(m_sec / (t + 1), half_eff) / la - rp
            rf5 = (t - 2 + m_sec / (2 * la) - rp) / (t - 1)
            if rf < max(math.ceil(x) for x in (rf1, rf2, rf3, rf4, rf5)):
                continue
            r3 = t // 3  # the Groebner term added after ePrint 2023/537
            over = (rf - 1) * t + rp + r3 + r3 * (rf // 2) + rp + alpha
            under = r3 * (rf // 2) + rp + alpha
            if math.ceil(2 * log2(math.comb(over, under))) < m_sec:
                continue
            rf_m, rp_m = (rf + 2, math.ceil(rp * 1.075)) if margin else (rf, rp)
            cost = t * rf_m + rp_m
            if best is None or cost < best[0] or (cost == best[0] and rf_m < best[1]):
                best = (cost, rf_m, rp_m)
    return best[1], best[2]


# --------------------------------------------------------------------------------------------
# C. Reproduce published numbers before using the formulas
# --------------------------------------------------------------------------------------------


def part_c():
    print("\nC. Reproduction of published numbers (acceptance: within one bit)")
    # The papers print integers. `interval` is the distance from the value computed here to the
    # unit interval [v, v + 1) a truncated v stands for; `gap` is the plain |computed - v|.
    stats = {"interval": 0.0, "gap": 0.0, "floor_equal": 0, "entries": 0}

    def deviation(got, published):
        dev = max(published - got, got - (published + 1), 0.0)
        stats["interval"] = max(stats["interval"], dev)
        stats["gap"] = max(stats["gap"], abs(got - published))
        stats["floor_equal"] += math.floor(got) == published
        stats["entries"] += 1
        return dev

    # 2026/1905 Table 2: CICO-2, R_F = 8, t = 8, |F| ~ 2^(lambda/2), omega = 2.81, first full
    # round skipped. Per method: the cost at the designers' R_P, then (cost, R_P) for the highest
    # R_P whose cost stays below 2^lambda. Columns: (lambda, d, designers' R_P).
    omega = 2.81
    cols = [(128, 3, 41), (128, 5, 27), (128, 7, 22), (256, 3, 84), (256, 5, 57), (256, 7, 50)]
    table2 = {
        "Groebner": (
            [244, 267, 283, 436, 463, 504],
            [(124, 14), (123, 5), (126, 2), (253, 43), (254, 25), (252, 18)],
        ),
        "Eval-interp": (
            [178, 189, 197, 316, 330, 357],
            [(126, 25), (127, 14), (122, 9), (255, 65), (255, 41), (254, 32)],
        ),
        "Guess&GCD": (
            [155, 158, 160, 289, 293, 305],
            [(126, 24), (126, 14), (125, 10), (255, 63), (255, 41), (253, 32)],
        ),
        "Villard": (
            [151, 162, 169, 265, 278, 300],
            [(127, 32), (126, 18), (127, 13), (255, 80), (255, 51), (254, 40)],
        ),
    }

    def cost_1905(method, lam, d, rp):
        delta, di = log2(d) * (7 + rp), log2(d) * (14 + rp)
        if method == "Groebner":
            return c_fglm(di, omega)
        if method == "Eval-interp":
            return c_eval_interp(di, delta)
        if method == "Guess&GCD":
            return c_guess_gcd(lam / 2, delta)
        return c_villard(di, delta, omega)

    max_ok = 0
    for method, (full, broken) in table2.items():
        devs = []
        for (lam, d, rp_full), pub_full, (pub_cost, pub_rp) in zip(cols, full, broken):
            devs.append(deviation(cost_1905(method, lam, d, rp_full), pub_full))
            devs.append(deviation(cost_1905(method, lam, d, pub_rp), pub_cost))
            my_max = max(rp for rp in range(1, 200) if cost_1905(method, lam, d, rp) < lam)
            max_ok += my_max == pub_rp
        print(f"  2026/1905 Table 2, {method:12s}: 12 entries, max deviation {max(devs):.2f} bit")
    check(
        "2026/1905 Table 2: all 48 published costs reproduced within one bit",
        stats["interval"] < 0.1 and stats["gap"] < 1.0,
        f"{stats['floor_equal']}/{stats['entries']} equal after truncation; largest |computed - printed| {stats['gap']:.2f} bit",
    )
    check(
        "2026/1905 Table 2: 'highest R_P broken' recomputed",
        max_ok == 24,
        f"{max_ok}/24 equal to the published R_P",
    )

    # 2026/1905 Table 3 "Th." columns: KoalaBear, t = 4, d = 3, R_F = 2, no round skip.
    # R_P: (Groebner, evaluation-interpolation, Villard).
    table3 = {4: (35, 30, 27), 5: (40, 34, 31), 6: (44, 37, 34), 7: (48, 41, 37), 8: (53, 44, 39)}
    devs = []
    for rp, (gb, ei, vil) in table3.items():
        delta, di = log2(3) * (2 + rp), log2(3) * (4 + rp)
        devs.append(deviation(c_fglm(di, omega), gb))
        devs.append(deviation(c_eval_interp(di, delta), ei))
        devs.append(deviation(c_villard(di, delta, omega), vil))
    check(
        "2026/1905 Table 3: 15 theoretical costs reproduced, each within 0.1 bit of the printed unit interval",
        max(devs) < 0.1,
        f"Tables 2 and 3 together: {stats['floor_equal']}/{stats['entries']} equal after truncation; "
        f"largest |computed - printed| {stats['gap']:.2f} bit",
    )

    # 2026/1692 Table 1: KoalaBear, t = 24, alpha = 3; time to one decimal.
    lq = log2(KOALABEAR)
    rows = [
        (c_cz(log2(3) * 28, lq), 93.7),  # CICO-1 (1,23,4) baseline
        (c_cz(log2(3) * 5, lq), 20.8),  # CICO-1 (1,23,4) with GSR
        (c_sycz2(log2(3) * 25, lq), 163.4),  # CICO-2 (1,20,4) baseline
        (c_sycz2(log2(3) * 4, lq), 30.3),  # CICO-2 (1,20,4) with GSR
    ]
    dev = max(abs(got - pub) for got, pub in rows)
    check("2026/1692 Table 1: four published time costs reproduced", dev < 0.1, f"max deviation {dev:.2f} bit")

    # 2026/1792 Table C.1, model 3 (nonlinear trail), Poseidon2, r_F = 6, c = d = 1, omega = 2:
    # minimum r_P reaching 2^128. t = 4 is the only width where the entry is above the model floor.
    def min_rp_model3(alpha, t):
        for rp in range(1, 200):
            cost = model_1792(3, alpha, t, 1, 1, 3, 3, rp)
            if cost is not None and cost >= 128:
                return rp

    got = tuple(min_rp_model3(a, t) for a, t in ((3, 4), (5, 4), (7, 4), (5, 6), (5, 8)))
    check(
        "2026/1792 Table C.1 (C_GB column): r_P = 10, 6, 5 at t = 4 (alpha = 3, 5, 7); 9, 13 at t = 6, 8 (alpha = 5)",
        got == (10, 6, 5, 9, 13),
        str(got),
    )

    # 2026/1931 Table 5: designers' round numbers at 128 bits, R_F = 8.
    # (label, bits of p, log2 p, t): {alpha: published R_P}
    table5 = {
        ("64-bit", 64, 64.0, 8): {3: 41, 5: 27, 7: 22, 11: 17},
        ("64-bit", 64, 64.0, 12): {3: 42, 5: 27, 7: 22, 11: 18},
        ("256-bit", 254, 253.6, 3): {3: 83, 5: 56, 7: 46, 11: 37},
        ("256-bit", 254, 253.6, 8): {3: 84, 5: 57, 7: 47, 11: 37},
        ("32-bit", 32, 32.0, 16): {3: 21, 5: 14, 7: 13, 11: 13},
        ("32-bit", 32, 32.0, 24): {3: 23, 5: 22, 7: 21, 11: 21},
        # footnote of the table: R_P = 20 for KoalaBear (alpha = 3, t = 16)
        ("KoalaBear", 31, log2(KOALABEAR), 16): {3: 20},
    }
    hit, misses = 0, []
    for (name, bits, lp, t), row in table5.items():
        for alpha, pub in row.items():
            rf, rp = designers_round_numbers(bits, lp, t, alpha, 128)
            if (rf, rp) == (8, pub):
                hit += 1
            else:
                misses.append(f"{name} t={t} alpha={alpha}: got ({rf},{rp}), published (8,{pub})")
    total = hit + len(misses)
    check(
        "2026/1931 Table 5: designers' R_P reproduced exactly",
        not misses,
        f"{hit}/{total}" + ("; " + "; ".join(misses) if misses else ""),
    )


# --------------------------------------------------------------------------------------------
# D. This instance
# --------------------------------------------------------------------------------------------


def part_d():
    la, q = log2(ALPHA), LOG2_Q
    rounds = R_F + R_P
    rf, rfp = R_F // 2 - 1, R_F // 2  # Poseidon: the first S-box layer is free, 2026/1792 Sec. 4.2
    print(f"\nD. Cost models applied to t = {T}, alpha = {ALPHA}, R_F = {R_F}, R_P = {R_P}, |F| = p^2 ~ 2^{q:.1f}")
    print("   bits = log2(field operations) from the model, IGNORING the field size.")
    print(
        "   Generic cost of CICO-k on any permutation is |F|^k: "
        f"2^{q:.0f} (k = 1), 2^{2 * q:.0f} (k = 2), 2^{3 * q:.0f} (k = 3)."
    )

    def uni(skip):
        return c_uni(la * (rounds - skip), q)

    def gb1792(model, k):
        return model_1792(model, ALPHA, T, k, k, rf, rfp, R_P)

    nv1, nv2 = (T - 1) // 2, (T - 2) // 3  # free variables left by (k+1)-wise collapsing
    delta, di = la * (R_F - 1 + R_P), la * (2 * (R_F - 1) + R_P)
    di3 = la * (3 * (R_F - 1) + R_P)
    no_adaptive = "no (fixed matrix; budget)"
    # (problem, source, bits, applies, model)
    rows = [
        ("CICO-1", "BBLP22 via 2026/1931", uni(2), "yes", "univariate, 2 full rounds skipped"),
        ("CICO-1", "2026/1692", uni(2), "yes", f"pairwise collapsing (N_v = {nv1}): same 2 full rounds"),
        ("CICO-1", "2026/1692", uni(3), "upper bound", "+ bidirectional: last full round counted as skipped"),
        (
            "CICO-1",
            "2026/1692",
            c_cz(la * (rounds - 3), q),
            "upper bound",
            "paper's own solver (Cantor-Zassenhaus, d^2 log q), 3 skipped",
        ),
        (
            "CICO-1",
            "2026/1692",
            uni(1 + T - 2),
            "no (needs R_f0 <= 2)",
            f"GSR as if R_f0 = 1: 1 full + t - 2k = {T - 2} partial",
        ),
        (
            "CICO-1",
            "2026/1579",
            uni(4 + T - 1),
            no_adaptive,
            f"Slipway as if the matrix were adaptive: 4 full + t - k = {T - 1} partial",
        ),
        (
            "CICO-1",
            "2026/1254",
            uni(5),
            "no (cubic, R_F = 6)",
            "degree annihilation as if it held for x^5, R_F = 8: 2 full + 3 partial",
        ),
        ("CICO-1", "2026/1792", gb1792(2, 1), "yes", f"model 2 (linear trail, substitution), Ec = {T - 2}, C_GB"),
        ("CICO-1", "2026/1792", gb1792(3, 1), "yes", f"model 3 (NONLINEAR trail, substitution), Ec = {T - 2}, C_GB"),
        ("CICO-1", "2026/1792", gb1792(4, 1), "yes", f"model 4 (linear trail, direct), Ec = {T - 2}, C_GB"),
        ("CICO-1", "2026/1792", gb1792(5, 1), "yes", f"model 5 (NONLINEAR trail, direct), Ec = {T - 2}, C_GB"),
        (
            "CICO-1",
            "2026/1792",
            uni(1 + 2 * (T - 2)),
            "upper bound",
            f"trail length 2Ec = {2 * (T - 2)} fed to a univariate solver, 1 full skipped",
        ),
        (
            "CICO-1",
            "all of the above at once",
            uni(13),
            "no",
            "2 front + 1 back full + 10 partial skipped (not an attack)",
        ),
        ("CICO-1", "2025/1920", la * (rounds - 2), "bound", "ideal degree D_I = alpha^(R_F + R_P - 2)"),
        ("CICO-2", "2026/1905", c_villard(di, delta, 2.81), "yes", "modified Villard resultant, omega = 2.81, 1 full skipped"),
        ("CICO-2", "2026/1905", c_res2(ALPHA, R_F, R_P), "yes", "designer-side bound C_res2 (omega = 2, no logs)"),
        ("CICO-2", "2026/150 via 2026/1905", c_eval_interp(di, delta), "yes", "evaluation-interpolation resultant"),
        (
            "CICO-2",
            "2026/150, 2026/1254",
            c_guess_gcd(q, la * (rounds - 2)),
            "yes",
            "guess one variable + GCD, 2 full skipped (|F| trials)",
        ),
        ("CICO-2", "2025/2040 via 2026/1905", c_fglm(di, 2.81), "yes", "Groebner basis, change of ordering D_I^2.81"),
        (
            "CICO-2",
            "2026/1692",
            c_sycz2(delta, q),
            "yes",
            f"triplewise collapsing needs N_v >= 2, N_v = {nv2}: only round 1 skipped; SyCZ d^4 log q",
        ),
        ("CICO-2", "2026/1792", gb1792(2, 2), "yes", f"model 2, Ec = {T - 4}, C_GB"),
        ("CICO-2", "2026/1792", gb1792(3, 2), "yes", f"model 3, Ec = {T - 4}, C_GB"),
        ("CICO-2", "2026/1792", gb1792(4, 2), "yes", f"model 4, Ec = {T - 4}, C_GB"),
        ("CICO-2", "2026/1792", gb1792(5, 2), "yes", f"model 5, Ec = {T - 4}, C_GB"),
        (
            "CICO-2",
            "2026/1579",
            q + uni(9),
            no_adaptive,
            "Slipway as if adaptive: guess the control, 4 full + 5 partial",
        ),
        (
            "CICO-2",
            "all of the above at once",
            c_res2(ALPHA, R_F, R_P, skip_full=3, skip_partial=6),
            "no",
            "C_res2 with 3 full + 2Ec = 6 partial skipped (not an attack)",
        ),
        ("CICO-2", "2025/1920", di, "bound", "ideal degree D_I = alpha^(2(R_F - 1) + R_P)"),
        # CICO-3 is the largest k for which a width-7 state gives a determined system.
        ("CICO-3", "2025/2040 via 2026/1905", c_fglm(di3, 2), "yes", "Groebner basis, change of ordering D_I^2"),
        ("CICO-3", "2026/1792", gb1792(2, 3), "yes", "model 2, Ec = 1, C_GB"),
        ("CICO-3", "2026/1792", gb1792(3, 3), "yes", "model 3, Ec = 1, C_GB"),
        ("CICO-3", "2026/1792", gb1792(4, 3), "yes", "model 4, Ec = 1, C_GB"),
        ("CICO-3", "2026/1792", gb1792(5, 3), "yes", "model 5, Ec = 1, C_GB"),
        ("CICO-3", "2025/1920", di3, "bound", "ideal degree D_I = alpha^(3(R_F - 1) + R_P)"),
    ]

    print(f"   {'problem':7s} {'source':24s} {'bits':>7s}  {'applies':25s} model")
    for problem, source, bits, applies, model in rows:
        print(f"   {problem:7s} {source:24s} {bits:7.1f}  {applies:25s} {model}")

    def lowest(kind=None):
        return min((r for r in rows if kind is None or r[3] == kind), key=lambda r: r[2])

    low, low_attack, low_bound = lowest(), lowest("yes"), lowest("bound")
    print(f"   lowest of all rows:           {low[2]:.1f} bits ({low[0]}, {low[1]}: {low[4]})")
    print(f"   lowest attack that applies:   {low_attack[2]:.1f} bits ({low_attack[0]}, {low_attack[1]}: {low_attack[4]})")
    print(f"   lowest ideal-degree bound:    {low_bound[2]:.1f} bits ({low_bound[0]})")
    check("every cost model evaluates to at least 128 bits on this instance", low[2] >= 128, f"minimum {low[2]:.1f}")
    print(
        f"   degree alone, all 13 skips at once: alpha^({rounds} - 13) = 2^{la * (rounds - 13):.1f}"
        " (the one figure below 128; log factors excluded)"
    )

    ec = RATE - min(CAPACITY, DIGEST)
    print(f"\n   Sponge as deployed (rate {RATE}, capacity {CAPACITY}, digest {DIGEST}):")
    print(f"     extra-constraint budget of 2026/1792, Ec = r - min(c, d) = {ec} < 0: no subspace-trail budget;")
    print(f"     one block gives {RATE} unknowns for {DIGEST} digest equations;")
    print(f"     generic collision 2^{CAPACITY * q / 2:.0f}; an algebraic step fixes at most {RATE} cells per call.")

    # Extension-field specific. Frobenius is GF(p)-linear, so over GF(p) the round function still
    # has degree alpha, and a function of one GF(p^2) cell has GF(p)-degree at most 2(p - 1), not
    # p^2 - 1. A sum over a d-dimensional GF(p)-affine subspace (p^d evaluations) vanishes while
    # the GF(p)-degree alpha^r stays below d(p - 1). Over a prime field of the same size the only
    # additive subgroup is the whole field, which needs degree below the field size.
    print("\n   Integral (zero-sum) distinguishers over GF(p)-subspaces, the structure a prime field lacks:")
    for dim in (1, 2, 4):
        r_max = max(r for r in range(1, 80) if ALPHA**r < dim * (P - 1))
        print(f"     dimension {dim} over GF(p), 2^{31 * dim} evaluations: degree bound holds for {r_max} of {rounds} rounds")
    r_prime = max(r for r in range(1, 80) if ALPHA**r < P * P - 1)
    print(f"     for comparison, a 62-bit PRIME field: whole field, 2^62 evaluations, {r_prime} rounds")

    print("\n   Minimum R_P for 128 bits:")
    raw = designers_round_numbers(62, q, T, ALPHA, 128, margin=False)
    margined = designers_round_numbers(62, q, T, ALPHA, 128)
    print(f"     designers' formulas, n = 62 (attack must beat |F|^k):  (R_F, R_P) = {raw}; with their margin {margined}")
    raw = designers_round_numbers(62, q, T, ALPHA, 128, margin=False, blind_to_field=True)
    blind = designers_round_numbers(62, q, T, ALPHA, 128, blind_to_field=True)
    print(f"     same formulas, field size ignored (128 bits of degree): (R_F, R_P) = {raw}; with their margin {blind}")

    def min_rp(pred):
        return next(rp for rp in range(1, 400) if pred(rp))

    deg2 = min_rp(lambda rp: la * (R_F + rp - 2) >= 128)
    uni2 = min_rp(lambda rp: c_uni(la * (R_F + rp - 2), q) >= 128)
    res2 = min_rp(lambda rp: c_res2(ALPHA, R_F, rp) >= 128)
    ideal3 = min_rp(lambda rp: la * (3 * (R_F - 1) + rp) >= 128)
    deg13 = min_rp(lambda rp: la * (R_F + rp - 13) >= 128)
    uni13 = min_rp(lambda rp: c_uni(la * (R_F + rp - 13), q) >= 128)
    print(f"     CICO-1 degree alone >= 2^128, 2 full rounds skipped:        R_P >= {deg2}  (x1.075 = {math.ceil(deg2 * 1.075)})")
    print(f"     CICO-1 univariate cost >= 2^128, 2 full rounds skipped:     R_P >= {uni2}")
    print(f"     CICO-2 C_res2 >= 2^128 (2026/1905):                         R_P >= {res2}")
    print(f"     CICO-3 ideal degree >= 2^128 (2025/1920):                   R_P >= {ideal3}")
    print(f"     CICO-1 degree alone, all 13 skips at once (not an attack):  R_P >= {deg13}")
    print(f"     CICO-1 univariate cost, all 13 skips at once:               R_P >= {uni13}")
    strictest = max(blind[1], math.ceil(deg2 * 1.075))
    print(f"     strictest margined minimum that applies: {strictest}; deployed R_P = {R_P}, {R_P - strictest} rounds above it")
    check("deployed R_P covers the strictest margined minimum that applies", R_P >= strictest)


def main():
    m, rc = part_a()
    part_b(m, rc)
    part_c()
    part_d()
    print()
    if FAILURES:
        print(f"RESULT: {len(FAILURES)} check(s) FAILED: " + "; ".join(FAILURES))
        return 1
    print("RESULT: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
