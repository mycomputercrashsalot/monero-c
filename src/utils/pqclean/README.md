# The vendored ML-KEM-768

The ML-KEM-768 of FIPS 203 that the hybrid envelope of `monero_c_pq` uses, vendored from
[PQClean](https://github.com/PQClean/PQClean) at commit
`0586a824fc0d49df0b6b6e9179d8d15d06d0974f` (August 2026).

What was taken:

- `crypto_kem/ml-kem-768/clean/` in full, minus the upstream `Makefile`s that the CMake build of
  this repository replaces: cbd.c, indcpa.c, kem.c, ntt.c, poly.c, polyvec.c, reduce.c,
  symmetric-shake.c, verify.c and their headers.
- `crypto_kem/ml-kem-1024/clean/` in the same shape, which the third registry entry -- the
  three-way combiner of X25519, ML-KEM-768, and ML-KEM-1024 -- adds.
- `crypto_sign/ml-dsa-65/clean/` minus the upstream `Makefile`s: api.c's family of ntt.c,
  packing.c, poly.c, polyvec.c, reduce.c, rounding.c, sign.c, symmetric-shake.c and their
  headers, which the second registry entry -- the hybrid Ed25519 and ML-DSA-65 signature --
  adds.

The parameter headers of the two KEMs define the same unqualified `KYBER_*` macro names, so the
sizes the entries use are pinned as the FIPS 203 literals in `monero_c_pq.cpp` rather than
resolved through whichever header the preprocessor met last.
- The common subset that ml-kem-768's clean build needs: compat.h, fips202.c/h, randombytes.c/h.
  The seed expander, the AES and the SP 800-185 of the upstream common directory belong to other
  algorithms and are not vendored.

The files are unmodified from the upstream commit. The license of the algorithm implementation is
the CC0 dedication of `LICENSE`; `common/randombytes.c` carries its own MIT header and
`common/fips202.c` its own public-domain note, as upstream.

An upgrade re-vendors from a newer PQClean commit, updates this file's hash, and reruns the
known-answer vectors of the test suite, which pin the answers of the spec byte for byte.
