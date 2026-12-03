#!/usr/bin/env python3
"""BEEP (Bloemen, Garreta, ePrint 2026/2930) against the pricing the proven gate uses today.

    python3 beep_soundness.py                  # the tables, as markdown
    python3 beep_soundness.py --selftest       # the paper's own example parameters; exit 1 on mismatch
    python3 beep_soundness.py --check FILE     # FILE must hold exactly these tables; exit 1 otherwise
    python3 beep_soundness.py --write FILE     # replace the tables held in FILE

(a) is `fri_soundness.py`: BCGM Lemma 9.3 for the powers-of-alpha batching, BCIKS20 Lemma 8.2 /
Thm 8.3 for the folds and the queries. It prices the PCS the code runs.

(b) is a COUNTERFACTUAL. The membership PCS has no sample between a round commitment and its fold
challenge, and it batches its l openings with powers of one alpha, so no BEEP theorem applies to it
(see docs/beep-multi-sample-deep-assessment.md). (b) prices the PCS that would exist if every
two-to-one combination were a BEEP round:

  b1  the l-word batching stays as it is and keeps its BCGM term; each binary FRI fold becomes a
      BEEP round;
  b2  the batching is replaced by ceil(log2 l) BEEP folds of an interleaved code, followed by the
      FRI folds as in b1.

One BEEP round on two words of block length n and rate rho, at agreement s = ceil((sqrt(rho) + eta) n),
with N = max(n - s + 1, 2), the Johnson list L = floor(1 / (2 eta sqrt(rho))), m samples of an evader
of error mu/|F| each, and an integer threshold t >= N + 1 (the paper's theorem `t:beep_soundness`,
for a general threshold as its experiments section and the authors' `beep_params.py` state it):

    kappa_1(t) = (|F| L)^3 (mu/|F|)^m / (t (t - 1) (t - N))      samples
    kappa_2(t) = (t - 1 + 2 L) / |F|                             fold challenge and sumcheck round
    kappa_3    = L / |F|                                         batching of the linear claims

(b) takes, per round, the least t with kappa_1(t) <= kappa_2(t), and the univariate evader
(mu = message length - 1; for a batching fold the message is the half of the rows that is folded).
The round errors and the query error (sqrt(rho) + eta)^queries 2^-PoW are added, as (a) adds its
terms. At the paper's own threshold t = N + 1, kappa_1 exceeds 1 for m <= 3 on these parameter
sets; a larger t trades kappa_1 for kappa_2, which is what the search does.

The round arithmetic of (b) is exact (integers and rationals) up to the final log2; the query term
and (a) are floats, as in `fri_soundness.py`. Standard library only.
"""
import argparse
import csv
import difflib
import functools
import json
import math
import sys
from fractions import Fraction
from pathlib import Path

import fri_soundness as cur

HERE = Path(__file__).resolve().parent
VECTORS = HERE / "beep_paper_vectors.json"
PROOF_BYTES = HERE / "proof_bytes.csv"
BEGIN, END = "<!-- beep_soundness.py:begin -->", "<!-- beep_soundness.py:end -->"

SAMPLES = (2, 3, 4, 5)
TARGET_BITS = 128
HASH_BITS = 128                              # SHAKE256/256 collision, as in fri_soundness.py
BYTES_DEPTH = 32                             # the measured proofs the byte columns use
RETUNE_ETAS = ("0.05", "0.02", "0.01", "0.005", "0.002", "0.001")
BASE_PRIME = {math.log2(cur.M31): cur.M31, math.log2(cur.BABYBEAR): cur.BABYBEAR}


# ------------------------------------------------------------------ exact helpers
def log2_fraction(x):
    return math.log2(x.numerator) - math.log2(x.denominator)


def bits(error):
    """-log2 of an error probability; a bound of 1 or more says nothing."""
    if error == 0:
        return math.inf
    return max(-log2_fraction(Fraction(error)), 0.0)


def add_bits(*terms):
    return -math.log2(sum(2.0 ** -t for t in terms))


def agreement(n, log_inv_rate, eta):
    """ceil((sqrt(rho) + eta) n): the least integer s >= eta n with (s - eta n)^2 >= rho n^2."""
    reaches = lambda s: s >= eta * n and (s - eta * n) ** 2 * 2 ** log_inv_rate >= n * n
    s = int((2.0 ** (-log_inv_rate / 2) + float(eta)) * n)
    while reaches(s - 1):
        s -= 1
    while not reaches(s):
        s += 1
    return s


def johnson_list(log_inv_rate, eta):
    """floor(1 / (2 eta sqrt(rho))): the largest L with (2 eta L)^2 <= 1/rho."""
    fits = lambda size: (2 * eta * size) ** 2 <= 2 ** log_inv_rate
    size = int(1 / (2 * float(eta) * 2.0 ** (-log_inv_rate / 2)))
    while not fits(size):
        size -= 1
    while fits(size + 1):
        size += 1
    return max(size, 1)


def least(lo, hi, reached):
    """The least integer in [lo, hi] at which the monotone predicate holds, or None."""
    if not reached(hi):
        return None
    while lo < hi:
        mid = (lo + hi) // 2
        lo, hi = (lo, mid) if reached(mid) else (mid + 1, hi)
    return lo


# ------------------------------------------------------------------ one BEEP round
class Fold:
    """A BEEP round on two words: field size q, block length n, rate 2^-log_inv_rate, slack eta,
    `samples` samples of an evader of error evader_degree / q each."""

    LIST_EXPONENT = 3                        # (|F| L)^3: triples of (challenge, pretender) pairs
    SUMCHECK_LISTS = 2                       # the 2 L of kappa_2

    def __init__(self, q, n, log_inv_rate, eta, evader_degree, samples):
        self.q, self.samples, self.evader_degree = q, samples, evader_degree
        self.line_bound = max(n - agreement(n, log_inv_rate, eta) + 1, 2)
        self.list_size = johnson_list(log_inv_rate, eta)

    def kappa1(self, t):
        pretenders = (self.q * self.list_size) ** self.LIST_EXPONENT
        return Fraction(pretenders * self.evader_degree ** self.samples,
                        self.q ** self.samples * t * (t - 1) * (t - self.line_bound))

    def kappa2(self, t):
        return Fraction(t - 1 + self.SUMCHECK_LISTS * self.list_size, self.q)

    def kappa3(self):
        return Fraction(self.list_size, self.q)

    def balanced_threshold(self):
        """The least t with kappa_1(t) <= kappa_2(t), or None when no t below |F| has it."""
        samples_error = (self.q * self.list_size) ** self.LIST_EXPONENT \
            * self.evader_degree ** self.samples * self.q
        lists = self.SUMCHECK_LISTS * self.list_size
        scale = self.q ** self.samples
        balanced = lambda t: \
            samples_error <= scale * t * (t - 1) * (t - self.line_bound) * (t - 1 + lists)
        return least(self.line_bound + 1, self.q, balanced)

    def error(self):
        t = self.balanced_threshold()
        if t is None:
            return Fraction(1)
        return min(self.kappa1(t) + self.kappa2(t) + self.kappa3(), Fraction(1))


def paper_rule(fold_type, q, n, log_inv_rate, eta, evader_degree, target, max_samples, max_grinding):
    """The parameter rule of the paper's experiments: per m the least t with kappa_1(t) <= 2^-target
    and the grinding g of the fold challenge, the least g with (t + 3 L) / q < 2^(g - target); the
    least g, then the fewest samples. Returns (fold, t) or None."""
    best = None
    for samples in range(1, max_samples + 1):
        fold = fold_type(q, n, log_inv_rate, eta, evader_degree, samples)
        t = least(fold.line_bound + 1, 2 ** 100,
                  lambda t: fold.kappa1(t) * 2 ** target <= 1)
        if t is None:
            continue
        grinding = 0
        while (t + 3 * fold.list_size) * 2 ** target >= q * 2 ** grinding:
            grinding += 1
        if grinding <= max_grinding and (best is None or grinding < best[0]):
            best = (grinding, fold, t)
    return best and best[1:]


def paper_queries(log_inv_rate, eta, grinding, target):
    """The least Q with (sqrt(rho) + eta)^Q 2^-grinding < 2^-target."""
    theta = 2.0 ** (-log_inv_rate / 2) + float(eta)
    return int(max(target - grinding, 0) / -math.log2(theta)) + 1


def original_deep_bits(field_bits, list_size, dimension, log2_loss):
    """BGKS19 (DEEP-FRI) Thm 4.1 as the paper quotes it, for a loss eps = 2^log2_loss in the radius:
    max{2 L (k/q + eps)^(1/3), 4 / (eps^2 q)}."""
    inner = log2_loss + math.log2(1 + dimension * 2.0 ** (-field_bits - log2_loss))  # log2(k/q + eps)
    return min(-(1 + math.log2(list_size) + inner / 3), field_bits + 2 * log2_loss - 2)


# ------------------------------------------------------------------ the paper's own numbers
def paper_mismatches(vectors, fold_type):
    setting, found = vectors["setting"], []
    q, rate = 2 ** setting["field_bits"], setting["log_inv_rate"]
    eta, target = Fraction(setting["eta"]), setting["target_bits"]
    for row in vectors["rows"]:
        tag = f"message 2^{row['message_log2']}"
        selected = paper_rule(fold_type, q, 2 ** row["log_n"], rate, eta, row["evader_degree"],
                              target, setting["max_samples"], setting["max_fold_grinding_bits"])
        if selected is None:
            found.append(f"{tag}: no parameters reach {target} bits")
            continue
        fold, t = selected
        got = {
            "list_size": fold.list_size,
            "line_bound": fold.line_bound,
            "samples": fold.samples,
            "threshold": t,
            "kappa1_bits": bits(fold.kappa1(t)),
            "kappa2_bits": bits(fold.kappa2(t)),
            "queries": paper_queries(rate, eta, setting["query_grinding_bits"], target),
            "queries_baseline_eta": paper_queries(rate, Fraction(setting["baseline_eta"]),
                                                  setting["query_grinding_bits"], target),
        }
        for name, value in got.items():
            want = row[name]
            same = abs(value - want) < 1e-6 if isinstance(want, float) else value == want
            if not same:
                found.append(f"{tag}: {name} = {value}, the paper has {want}")
    return found


class CubeAsSquare(Fold):
    """Wrong on purpose: the list factor squared instead of cubed."""
    LIST_EXPONENT = 2


class FoldErrorOfTheAbstract(Fold):
    """Wrong on purpose: the fold error (delta n + 1) / |F| of the abstract, without the 2 L that
    the round of the protocol adds."""
    SUMCHECK_LISTS = 0


def selftest(vectors_path):
    vectors = json.loads(Path(vectors_path).read_text())
    failures = paper_mismatches(vectors, Fold)
    rows = len(vectors["rows"])
    print(f"paper table 'errors': {rows} rows, {len(failures)} mismatches")
    for mutant in (CubeAsSquare, FoldErrorOfTheAbstract):
        caught = paper_mismatches(vectors, mutant)
        print(f"wrong formula {mutant.__name__}: {len(caught)} mismatches (must be > 0)")
        if not caught:
            failures.append(f"the comparison accepts {mutant.__name__}")
    # The paper's introduction: the one-sample bound of BGKS19 needs |F| >= 2^904 L^6 for 128 bits,
    # with the loss eps = 2^-387 / L^3.
    list_size, dimension = vectors["rows"][0]["list_size"], 2 ** 8
    field_bits = 904 + 6 * math.log2(list_size)
    deep = original_deep_bits(field_bits, list_size, dimension, -387 - 3 * math.log2(list_size))
    print(f"one-sample DEEP at |F| = 2^904 L^6: {deep:.6f} bits (the paper: 128)")
    if abs(deep - 128) > 1e-6:
        failures.append(f"one-sample DEEP bound: {deep} bits at |F| = 2^904 L^6, the paper has 128")
    for failure in failures:
        print(f"MISMATCH {failure}")
    print("selftest: FAIL" if failures else "selftest: ok")
    return 1 if failures else 0


# ------------------------------------------------------------------ the membership parameter sets
def field_size(arm):
    return BASE_PRIME[arm.cell_bits] ** arm.challenge_ext_deg


def field_bits(arm):
    return arm.challenge_ext_deg * arm.cell_bits


def batching_folds(arm):
    return math.ceil(math.log2(arm.batched))


def fri_folds(arm):
    return arm.lde_log2 - arm.log_blowup


def gate_eta(arm):
    """The slack of (a): its agreement is sqrt(rho) (1 + 1/(2 m)) with m = 3."""
    return Fraction(repr(2.0 ** (-arm.log_blowup / 2) / (2 * cur.M)))


@functools.lru_cache(maxsize=None)
def beep_commit_error(arm, eta, samples, batching):
    """Sum of the round errors of the BEEP rounds of b2 (`batching`) or b1."""
    q, n = field_size(arm), 2 ** arm.lde_log2
    k = n >> arm.log_blowup
    folds = []
    if batching:
        rows = 2 ** batching_folds(arm)
        while rows > 1:
            rows //= 2
            folds.append(Fold(q, n, arm.log_blowup, eta, rows * k - 1, samples))
    for _ in range(fri_folds(arm)):
        n, k = n // 2, k // 2
        folds.append(Fold(q, n, arm.log_blowup, eta, k - 1, samples))
    return sum(fold.error() for fold in folds)


def query_bits(arm, eta, queries, pow_bits):
    theta = 2.0 ** (-arm.log_blowup / 2) + float(eta)
    return -queries * math.log2(theta) + pow_bits


def current(arm, pow_bits, queries=None, m=cur.M):
    """(eps_MCA, eps_C, query, eps_FRI) bits of (a)."""
    return cur.fri_proven(field_bits(arm), arm.log_blowup, queries or arm.num_queries, pow_bits,
                          arm.lde_log2, arm.batched, m=m)


def b1_bits(arm, samples, pow_bits):
    eta = gate_eta(arm)
    folds = bits(beep_commit_error(arm, eta, samples, batching=False))
    return add_bits(current(arm, pow_bits)[0], folds,
                    query_bits(arm, eta, arm.num_queries, pow_bits))


def b2_bits(arm, samples, pow_bits, eta=None, queries=None):
    eta = gate_eta(arm) if eta is None else eta
    commit = bits(beep_commit_error(arm, eta, samples, batching=True))
    return add_bits(commit, query_bits(arm, eta, queries or arm.num_queries, pow_bits))


def system_bits(arm, fri):
    """min over the DEEP-ALI term, the FRI phase and the hash, as the gate takes it."""
    deep = cur.deep_ali_bits(field_bits(arm), arm.max_deg, arm.lde_log2)
    return min(deep, fri, HASH_BITS)


def affine_bits(arm, samples):
    """Closed form of the paper's affine theorem (`t:affine_main_0`, t = 2 |F|) for the first FRI
    fold: samples (|F| L)^3 ((k + 1) / |F|)^m / 3, fold challenge 2 / |F|."""
    q, n = field_size(arm), 2 ** arm.lde_log2 // 2
    dimension = n >> arm.log_blowup
    list_size = johnson_list(arm.log_blowup, gate_eta(arm))
    sample_error = Fraction((q * list_size) ** 3 * (dimension + 1) ** samples, 3 * q ** samples)
    return bits(sample_error), bits(Fraction(2, q))


# ------------------------------------------------------------------ proof bytes
def measured(path):
    """{arm key: row} of the probe's CSV at BYTES_DEPTH, every number an int."""
    with open(path, newline="") as handle:
        rows = [row for row in csv.DictReader(handle) if int(row["depth"]) == BYTES_DEPTH]
    return {row["arm"]: {k: int(v) for k, v in row.items() if v.isdigit()} for row in rows}


def bytes_at(row, queries):
    """The measured proof with `queries` queries: every query opens the same shape."""
    per_query = Fraction(row["query_input_bytes"] + row["query_fold_bytes"], row["queries"])
    fixed = row["total"] - row["query_input_bytes"] - row["query_fold_bytes"]
    return fixed + per_query * queries


def sample_bytes(arm, row, samples, batching):
    """Bytes of the sample answers alone: two vectors of m challenge-field elements per BEEP round,
    at the measured element size. A lower bound: whatever proves the folded word consistent with
    the answers is not counted."""
    element = Fraction(row["opened_values"], arm.batched)
    rounds = row["fold_rounds"] + (batching_folds(arm) if batching else 0)
    return rounds * 2 * samples * element


# ------------------------------------------------------------------ fewest queries for the target
def fewest_queries(reaches):
    return least(1, 4096, reaches)


def retune_current(arm, fixed_m):
    """(queries, m) of (a) with the fewest queries whose post-quantum FRI phase reaches the target."""
    best = None
    for m in ([cur.M] if fixed_m else range(3, 65)):
        queries = fewest_queries(
            lambda count: current(arm, arm.pow_bits / 2, count, m)[3] >= TARGET_BITS)
        if queries is not None and (best is None or queries < best[0]):
            best = (queries, m)
    return best


def retune_beep(arm, samples):
    """(queries, eta) of b2 with the fewest queries, over RETUNE_ETAS and the slack of (a)."""
    best = None
    for eta in [gate_eta(arm)] + [Fraction(e) for e in RETUNE_ETAS]:
        commit = bits(beep_commit_error(arm, eta, samples, batching=True))
        queries = fewest_queries(lambda count: add_bits(
            commit, query_bits(arm, eta, count, arm.pow_bits / 2)) >= TARGET_BITS)
        if queries is not None and (best is None or queries < best[0]):
            best = (queries, eta)
    return best


# ------------------------------------------------------------------ the tables
def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    return lines + ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]


def one(value):
    """Bits to one decimal; a bound that says nothing (an error of 1 or more) is `none`."""
    return "none" if value == 0 else f"{value:.1f}"


def count(value):
    return f"{round(value):,}".replace(",", " ")


def render():
    proofs = measured(PROOF_BYTES)
    out = []

    out += ["**Table 1. Bits of the FRI phase, parameters unchanged** (96 queries, PoW 20 counted in "
            "full, the agreement of (a) for every column; `system` is the post-quantum minimum "
            "with the DEEP-ALI term and the hash, PoW halved).", ""]
    header = ["set", "log2 F", "log2 n", "l", "(a) eps_MCA", "(a) eps_C", "(a) query", "(a) FRI",
              "(a) system"]
    header += [f"(b1) m={m}" for m in SAMPLES] + [f"(b2) m={m}" for m in SAMPLES]
    header += ["(b2) system, best m"]
    rows = []
    for arm in cur.ARMS:
        mca, commit, query, fri = current(arm, arm.pow_bits)
        best_pq = max(b2_bits(arm, m, arm.pow_bits / 2) for m in SAMPLES)
        rows.append([arm.key, one(field_bits(arm)), arm.lde_log2, arm.batched, one(mca), one(commit),
                     one(query), one(fri), one(system_bits(arm, current(arm, arm.pow_bits / 2)[3]))]
                    + [one(b1_bits(arm, m, arm.pow_bits)) for m in SAMPLES]
                    + [one(b2_bits(arm, m, arm.pow_bits)) for m in SAMPLES]
                    + [one(system_bits(arm, best_pq))])
    out += table(header, rows)

    out += ["", f"**Table 2. Proof bytes, parameters unchanged** (measured proofs at tree depth "
            f"{BYTES_DEPTH}; the (b) columns add the sample answers only, a lower bound).", ""]
    header = ["set", "(a) measured", "of which queries", "fold rounds"]
    header += [f"(b1) m={m}" for m in SAMPLES] + [f"(b2) m={m}" for m in SAMPLES]
    rows = []
    for arm in cur.ARMS:
        row = proofs[arm.key]
        rows.append([arm.key, count(row["total"]),
                     count(row["query_input_bytes"] + row["query_fold_bytes"]), row["fold_rounds"]]
                    + [count(row["total"] + sample_bytes(arm, row, m, False)) for m in SAMPLES]
                    + [count(row["total"] + sample_bytes(arm, row, m, True)) for m in SAMPLES])
    out += table(header, rows)

    out += ["", f"**Table 3. Fewest queries whose post-quantum FRI phase reaches {TARGET_BITS} "
            "bits** (PoW halved; bytes are the measured proof rescaled to that many queries, plus "
            "the sample answers for (b2)).", ""]
    header = ["set", "(a) m=3: queries", "bytes", "(a) best m: queries", "m", "bytes"]
    for m in (4, 5):
        header += [f"(b2) m={m}: queries", "eta", "bytes"]
    rows = []
    for arm in cur.ARMS:
        row = proofs[arm.key]
        fixed, _ = retune_current(arm, fixed_m=True)
        free, free_m = retune_current(arm, fixed_m=False)
        cells = [arm.key, fixed, count(bytes_at(row, fixed)), free, free_m,
                 count(bytes_at(row, free))]
        for m in (4, 5):
            queries, eta = retune_beep(arm, m)
            size = bytes_at(row, queries) + sample_bytes(arm, row, m, True)
            cells += [queries, f"{float(eta):.4g}", count(size)]
        rows.append(cells)
    out += table(header, rows)

    out += ["", "**Table 4. Affine fold challenges** (the closed form of the paper's affine theorem "
            "for the first FRI fold: bits of the sample error per m, and of the fold challenge "
            "error 2/|F|; `none` is a bound of 1 or more).", ""]
    header = ["set"] + [f"samples, m={m}" for m in SAMPLES] + ["fold challenge"]
    rows = [[arm.key] + [one(affine_bits(arm, m)[0]) for m in SAMPLES]
            + [one(affine_bits(arm, SAMPLES[0])[1])] for arm in cur.ARMS]
    out += table(header, rows)
    return "\n".join(out) + "\n"


def held_tables(path):
    """(text before the block, the block, text after it), or None without the two markers."""
    text = Path(path).read_text()
    if BEGIN not in text or END not in text:
        return None
    before, rest = text.split(BEGIN, 1)
    held, after = rest.split(END, 1)
    return before, held.strip("\n") + "\n", after


def check(path, tables):
    parts = held_tables(path)
    if parts is None:
        print(f"{path}: no {BEGIN} ... {END} block")
        return 1
    if parts[1] == tables:
        print(f"{path}: tables are current")
        return 0
    sys.stdout.writelines(difflib.unified_diff(
        parts[1].splitlines(True), tables.splitlines(True), f"{path} (committed)",
        "beep_soundness.py"))
    print(f"{path}: tables are STALE")
    return 1


def write(path, tables):
    parts = held_tables(path)
    if parts is None:
        print(f"{path}: no {BEGIN} ... {END} block")
        return 1
    Path(path).write_text(f"{parts[0]}{BEGIN}\n{tables}{END}{parts[2]}")
    print(f"{path}: tables written")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--vectors", default=VECTORS, help="expected values for --selftest")
    parser.add_argument("--check", metavar="FILE")
    parser.add_argument("--write", metavar="FILE", help="replace the tables held in FILE")
    args = parser.parse_args()
    if args.selftest:
        return selftest(args.vectors)
    tables = render()
    if args.check:
        return check(args.check, tables)
    if args.write:
        return write(args.write, tables)
    sys.stdout.write(tables)
    return 0


if __name__ == "__main__":
    sys.exit(main())
