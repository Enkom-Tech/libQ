#!/usr/bin/env python3
"""Exhaustive single-fault check of a Toffoli-masked Saturnin S-box (obligation F-2).

Evidence for `HARDWARE.md` section 8.6.1. Standard library only:

    python3 lib-q-saturnin/docs/sifa_toffoli_check.py

What it establishes, by enumeration and for the S-box only:

  The Saturnin S-boxes sigma_0, sigma_1 and their inverses, written as the six in-place gates of
  spec v1.1 Figure 11b (the same six lines as `src/core.rs` `apply_sbox`), can be masked with the
  2-share and 3-share Toffoli circuits of Daemen, Dobraunig, Eichlseder, Gross, Mendel and Primas,
  "Protecting against Statistical Ineffective Fault Attacks", TCHES 2020(3) 508-543 (Circuit 5.a
  and Figure 7), and the result meets that paper's conditions for single-fault SIFA resistance:

  1. correct: unmasking the output gives the spec's Table 1 value for every input and mask;
  2. a permutation of the shared state (the paper's Lemma 1), so nothing is discarded;
  3. incomplete: the joint value of the wires any one basic circuit reads has the same
     distribution for all 16 native inputs. Whether a fault inside one basic circuit is
     ineffective is a function of exactly those wires, so its probability cannot depend on the
     native value, whatever the fault does (stuck-at, flip, or an arbitrary replacement function);
  4. every effective single fault reaches the output (the paper's Corollary 1): any non-zero
     deviation at the output of one basic circuit, and a flip of any single share between two
     basic circuits, changes the native S-box output, for every input and mask. A detector
     that compares outputs therefore catches it.

It also runs two negative controls, so that a pass above is not vacuous:

  A. the unmasked S-box with an output comparison: a stuck-at fault on one wire is ineffective
     with a probability that depends on the native input;
  B. the same masked circuit when one share is read by two basic circuits in the same clock cycle
     and a transient fault hits that shared read (the layout the paper's section 6.4 forbids).
     The paper's section 2.6 leak reappears: ineffectiveness depends on a native bit.

What it does NOT establish: anything about the linear layer, the key addition, the comparison
circuit, glitches, more than one fault per execution, or a combined fault and side-channel
adversary. Those are argued or scoped in `HARDWARE.md` section 8.6.1, not checked here.
"""

from itertools import product
import sys

# Spec v1.1 Table 1.
SIGMA_0 = [0, 6, 14, 1, 15, 4, 7, 13, 9, 8, 12, 5, 2, 10, 3, 11]
SIGMA_1 = [0, 9, 13, 2, 15, 1, 11, 7, 6, 4, 5, 3, 8, 12, 10, 14]

# Spec v1.1 Figure 11b, S_LAYER: (target, control, control, operation). `src/core.rs` lines 307-312.
SIGMA_GATES = [
    ("a", "b", "c", "and"),
    ("b", "a", "d", "or"),
    ("d", "b", "c", "or"),
    ("c", "b", "d", "and"),
    ("b", "a", "c", "or"),
    ("a", "b", "d", "or"),
]
# The inverse S-box is the same six gates in reverse order (`apply_inverse_sbox`).
SIGMA_INV_GATES = list(reversed(SIGMA_GATES))

VARS = ("a", "b", "c", "d")
# Which variable holds nibble bit 0..3 after the bit permutation: PI_0 and PI_1 of Figure 11b,
# as `apply_sbox` stores them.
PI_0 = ("b", "c", "d", "a")
PI_1 = ("d", "b", "a", "c")


class Masked:
    """A masked S-box as a list of basic circuits over an integer shared state.

    Wire (variable v, share s) is bit `4 * s + VARS.index(v)`; the native value of v is the
    parity of its shares.
    """

    def __init__(self, gates, shares):
        self.shares = shares
        self.width = 4 * shares
        self.nodes = []
        for target, y, z, op in gates:
            # `x ^= y | z` is `x ^= 1 ^ (~y & ~z)`: complement one share of each control, apply
            # the masked Toffoli, undo the complements, complement one share of the target.
            # Every step is a permutation that reads at most one share of any variable.
            if op == "or":
                self.nodes += [("not", self.wire(y, 0)), ("not", self.wire(z, 0))]
            self.nodes += self.toffoli(target, y, z)
            if op == "or":
                self.nodes += [("not", self.wire(y, 0)), ("not", self.wire(z, 0)), ("not", self.wire(target, 0))]

    def wire(self, var, share):
        return 4 * share + VARS.index(var)

    def toffoli(self, target, y, z):
        """Basic circuits of one masked Toffoli gate, each `target_i ^= y_j & z_k`.

        2 shares: Circuit 5.a (pTS). 3 shares: Figure 7 (pTT).
        """
        if self.shares == 2:
            triples = [(0, 0, 1), (0, 0, 0), (1, 1, 1), (1, 1, 0)]
        elif self.shares == 3:
            triples = [
                (0, 0, 0), (0, 0, 2), (0, 2, 0),
                (1, 1, 1), (1, 1, 0), (1, 0, 1),
                (2, 2, 2), (2, 2, 1), (2, 1, 2),
            ]
        else:
            raise ValueError("the paper defines 2 and 3 shares only")
        return [("pT", self.wire(target, i), self.wire(y, j), self.wire(z, k)) for i, j, k in triples]

    @staticmethod
    def apply(node, state):
        if node[0] == "not":
            return state ^ (1 << node[1])
        _, t, y, z = node
        return state ^ (((state >> y) & (state >> z) & 1) << t)

    def native(self, state, order):
        """Unmask: nibble whose bit i is the native value of variable order[i]."""
        folded = 0
        for s in range(self.shares):
            folded ^= (state >> (4 * s)) & 0xF
        return sum(((folded >> VARS.index(var)) & 1) << i for i, var in enumerate(order))


def native_gates(gates, values):
    """Run the unmasked gate chain on a dict of four bits."""
    v = dict(values)
    for target, y, z, op in gates:
        v[target] ^= (v[y] & v[z]) if op == "and" else (v[y] | v[z])
    return v


def check_sbox(label, gates, table, in_order, out_order, shares):
    """Run checks 1-4 on one masked S-box. Returns a list of failure strings."""
    failures = []
    m = Masked(gates, shares)
    nodes = m.nodes
    states = range(1 << m.width)  # every shared state is a sharing of exactly one native input
    native_in = [m.native(s, in_order) for s in states]

    # 0. The gate chain is the specified S-box at all.
    for x in range(16):
        out = native_gates(gates, {var: (x >> i) & 1 for i, var in enumerate(in_order)})
        got = sum(out[var] << i for i, var in enumerate(out_order))
        if got != table[x]:
            failures.append(f"{label}: native gate chain gives {got} for {x}, table says {table[x]}")

    # suffix[i][state] = native output after running nodes[i:] from `state`.
    suffix = [None] * (len(nodes) + 1)
    suffix[len(nodes)] = [m.native(s, out_order) for s in states]
    for i in range(len(nodes) - 1, -1, -1):
        nxt = suffix[i + 1]
        suffix[i] = [nxt[m.apply(nodes[i], s)] for s in states]

    # 1. Correctness.
    wrong = sum(1 for s in states if suffix[0][s] != table[native_in[s]])
    if wrong:
        failures.append(f"{label}/{shares} shares: {wrong} wrong unmasked outputs")

    # 2. Permutation of the shared state, 3. incompleteness, 4. propagation.
    current = list(states)
    leaking_nodes = 0
    escaped = 0
    for i, node in enumerate(nodes):
        wires = node[1:]
        # Every non-zero deviation on the wires this circuit touches, plus a flip of any single
        # wire of the shared state at this point (a fault on a register between two circuits).
        deviations = {sum(bit << w for bit, w in zip(dev, wires)) for dev in product((0, 1), repeat=len(wires)) if any(dev)}
        deviations |= {1 << w for w in range(m.width)}
        histograms = [dict() for _ in range(16)]
        after_table = suffix[i + 1]
        for s0 in states:
            before = current[s0]
            key = tuple((before >> w) & 1 for w in wires)
            hist = histograms[native_in[s0]]
            hist[key] = hist.get(key, 0) + 1
            after = m.apply(node, before)
            current[s0] = after
            good = after_table[after]
            for dev in deviations:
                if after_table[after ^ dev] == good:
                    escaped += 1
        if any(h != histograms[0] for h in histograms):
            leaking_nodes += 1
    is_permutation = len(set(current)) == len(states)
    if not is_permutation:
        failures.append(f"{label}/{shares} shares: the shared circuit is not a permutation")
    if leaking_nodes:
        failures.append(f"{label}/{shares} shares: {leaking_nodes} basic circuits read wires that depend on the native input")
    if escaped:
        failures.append(f"{label}/{shares} shares: {escaped} effective faults did not reach the native output")

    nonlinear = sum(1 for n in nodes if n[0] == "pT")
    print(
        f"  {label:<15} {shares} shares: {len(nodes):>2} basic circuits ({nonlinear} nonlinear), "
        f"{len(states)} shared inputs, wrong outputs={wrong}, permutation={'yes' if is_permutation else 'NO'}, "
        f"circuits with native-dependent inputs={leaking_nodes}, effective faults escaping={escaped}"
    )
    return failures


def control_unmasked():
    """Negative control A: unmasked sigma, stuck-at-0 on input wire `a`, output comparison."""
    per_bit = {0: [0, 0], 1: [0, 0]}  # native a -> [ineffective, total]
    for x in range(16):
        v = {var: (x >> i) & 1 for i, var in enumerate(VARS)}
        faulty = dict(v, a=0)
        same = native_gates(SIGMA_GATES, faulty) == native_gates(SIGMA_GATES, v)
        per_bit[v["a"]][0] += int(same)
        per_bit[v["a"]][1] += 1
    return per_bit


def control_shared_read():
    """Negative control B: 2-share masked sigma; a transient flip on share c1 as read by BOTH
    pT(a0,b0,c1) and pT(a1,b1,c1) of the first gate, with c1 itself left intact.

    That is a single fault only when the two basic circuits read c1 in the same clock cycle with
    no register between them, which the paper's section 6.4 rules out: "no share can be used
    twice in two different basic circuits within the same clock cycle". Ineffective means the
    unmasked output is unchanged.
    """
    m = Masked(SIGMA_GATES, 2)
    first_gate, rest = m.nodes[:4], m.nodes[4:]
    assert all(n[0] == "pT" for n in first_gate), "gate 1 of sigma is an AND: four pT circuits"
    c1 = m.wire("c", 1)
    per_bit = {0: [0, 0], 1: [0, 0]}  # native b -> [ineffective, total]
    for s0 in range(1 << m.width):
        good = s0
        for node in m.nodes:
            good = m.apply(node, good)
        faulty = s0
        for _, t, y, z in first_gate:
            z_bit = ((faulty >> z) & 1) ^ (1 if z == c1 else 0)
            faulty ^= (((faulty >> y) & 1) & z_bit) << t
        for node in rest:
            faulty = m.apply(node, faulty)
        b = (m.native(s0, VARS) >> VARS.index("b")) & 1
        per_bit[b][0] += int(m.native(faulty, VARS) == m.native(good, VARS))
        per_bit[b][1] += 1
    return per_bit


def main():
    failures = []
    print("Toffoli-masked Saturnin S-box: single-fault checks 1-4")
    cases = [
        ("sigma_0", SIGMA_GATES, SIGMA_0, VARS, PI_0),
        ("sigma_1", SIGMA_GATES, SIGMA_1, VARS, PI_1),
        ("sigma_0 inverse", SIGMA_INV_GATES, [SIGMA_0.index(i) for i in range(16)], PI_0, VARS),
        ("sigma_1 inverse", SIGMA_INV_GATES, [SIGMA_1.index(i) for i in range(16)], PI_1, VARS),
    ]
    for shares in (2, 3):
        for label, gates, table, in_order, out_order in cases:
            failures += check_sbox(label, gates, table, in_order, out_order, shares)

    print("Negative controls (each MUST show a dependence on a native bit)")
    a = control_unmasked()
    print(f"  A unmasked, stuck-at-0 on wire a:     ineffective {a[0][0]}/{a[0][1]} when a=0, {a[1][0]}/{a[1][1]} when a=1")
    if a[0][0] * a[1][1] == a[1][0] * a[0][1]:
        failures.append("control A shows no dependence; the checker cannot see a leak")
    b = control_shared_read()
    print(f"  B masked, shared read of c1 faulted:  ineffective {b[0][0]}/{b[0][1]} when b=0, {b[1][0]}/{b[1][1]} when b=1")
    if b[0][0] * b[1][1] == b[1][0] * b[0][1]:
        failures.append("control B shows no dependence; the checker cannot see a leak")

    if failures:
        print("FAIL")
        for f in failures:
            print("  -", f)
        return 1
    print("PASS: checks 1-4 hold for all eight masked S-boxes; both negative controls leak as expected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
