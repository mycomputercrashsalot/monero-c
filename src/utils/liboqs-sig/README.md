# liboqs 0.16.0 — the signature lane's library, vendored

The static library built from the same pinned 0.16.0 source as the sibling `liboqs/`
directory, with the SLH-DSA signature family enabled (the sibling was built with the HQC
KEM family alone). The second SLH-DSA verification the corpus's single-implementation
weakness named: the attestation vectors verify through liboqs's own implementation, not
only Bouncy Castle's. The build:

```
curl -sL https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.16.0.tar.gz | tar xz
cd liboqs-0.16.0
cmake -S . -B build-sig -DCMAKE_BUILD_TYPE=Release -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_ENABLE_KEMS=OFF -DOQS_ENABLE_SIGS=OFF -DOQS_ENABLE_SIG_SLH_DSA=ON
cmake --build build-sig -j8
```

The digest is pinned in the conformance repo's SUPPLY-CHAIN-DIGESTS.md beside the
sibling's.
