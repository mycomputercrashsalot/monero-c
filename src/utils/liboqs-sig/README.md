# liboqs 0.16.0 — the signature lane's library, vendored

The static library built from the same pinned 0.16.0 source as the sibling `liboqs/`
directory, with the SLH-DSA signature family alone enabled (the per-algorithm switches are the real
mechanism; the kem symbols reduce to the api residue, the build verifies at 11). The second SLH-DSA verification the corpus's single-implementation
weakness named: the attestation vectors verify through liboqs's own implementation, not
only Bouncy Castle's. The build:

```
curl -sL https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.16.0.tar.gz | tar xz
cd liboqs-0.16.0
cmake -S . -B build-sig -DCMAKE_BUILD_TYPE=Release -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_ENABLE_KEM_BIKE=OFF -DOQS_ENABLE_KEM_FRODOKEM=OFF -DOQS_ENABLE_KEM_NTRUPRIME=OFF -DOQS_ENABLE_KEM_NTRU=OFF -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=OFF -DOQS_ENABLE_KEM_KYBER=OFF -DOQS_ENABLE_KEM_HQC=OFF -DOQS_ENABLE_KEM_ML_KEM=OFF -DOQS_ENABLE_SIG_CROSS=OFF -DOQS_ENABLE_SIG_FALCON=OFF -DOQS_ENABLE_SIG_MAYO=OFF -DOQS_ENABLE_SIG_ML_DSA=OFF -DOQS_ENABLE_SIG_MQOM=OFF -DOQS_ENABLE_SIG_SNOVA=OFF -DOQS_ENABLE_SIG_UOV=OFF -DOQS_ENABLE_SIG_SLH_DSA=ON
cmake --build build-sig -j8
```

The digest is pinned in the conformance repo's SUPPLY-CHAIN-DIGESTS.md beside the
sibling's.
