"""Turn grandom_kat.c output into tests/vectors/lazer_grandom_v0.txt."""
import sys

print("""# LaZer discrete-Gaussian sampling and anon_cred masked message -- EXTERNAL ORACLE, third-party.
#
# origin: third-party (LaZer, https://github.com/lazer-crypto/lazer, commit
#         10eafeca4cd53ff4fc54193dce904dbd0026fefd -- NOT this repository's code).
# NOT self-generated: every number below was printed by LaZer's own src/lazer.c (intvec_grandom,
# polyvec_grandom, polymat_urandom, polyvec_mul/addmul through Intel HEXL) via
# tests/lazer-ref/grandom_kat.c, built for TARGET_AMD64 and TARGET_GENERIC with identical output.
# Regenerate with tests/lazer-ref/gen_grandom_kat.sh.
#
# Each "widths" and "maskmsg" block was printed by a FRESH process: LaZer keeps the Gaussian
# sign-bit buffer in function-static storage, so the rows inside one block depend on the rows
# before them in that block.
#
# Lines:
#   widths <seed>                       start of a process: intvec_grandom rows follow
#   g <log2o> <nelems> <dom> v0 ..      intvec_grandom(v[nelems], log2o, seed, dom)
#   maskmsg <seed> <msg> <l2bound>      start of a process: anon_cred.py user_t.maskmsg
#   rdom <d>                            dom at which l2sqr(r) <= l2bound first held
#   rl2sqr <n>                          l2sqr(r)
#   r <i> c0 .. c63                     r = polyvec_t.grandom_static(RING,16,1,seed,0,0,l2bound)
#   m <i> c0 .. c63                     m = polyvec_t(RING,8,msg), binary
#   t <i> c0 .. c63                     t = AR*r + AM*m mod 12289, values in [0, 12289)""")
for line in open(sys.argv[1]):
    sys.stdout.write(line)
