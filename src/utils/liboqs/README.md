# liboqs 0.16.0 — the fifth implementation family's library, vendored

The static library built from the official 0.16.0 source with the HQC and ML-KEM families
enabled and the other kem families disabled (the per-algorithm switches are the real mechanism;
the build verifies at 53 kem symbols, hqc present), pinned here the same way PQClean is pinned under
its sibling directory. The build:

```
curl -sL https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.16.0.tar.gz | tar xz
cd liboqs-0.16.0
cmake -S . -B build -DOQS_ENABLE_KEM_HQC=ON -DOQS_ENABLE_KEM_ML_KEM=ON -DOQS_ENABLE_KEM_BIKE=OFF -DOQS_ENABLE_KEM_FRODOKEM=OFF -DOQS_ENABLE_KEM_NTRUPRIME=OFF -DOQS_ENABLE_KEM_NTRU=OFF -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=OFF -DOQS_ENABLE_KEM_KYBER=OFF \
  -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_BUILD_TYPE=Release \
  -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
cmake --build build -j8
cp build/lib/liboqs.a <this directory>/lib/
cp build/include/oqs/*.h <this directory>/include/oqs/
```

The version skew the tests name: this 0.16.0 answers the HQC round-4 shapes (the
thirty-two-byte shared secret, the `HQC-1` algorithm name), while the rust lane's
oqs-sys vendors 0.13.0 (the round-3 sixty-four-byte secret) and bouncy castle 1.80
answers its own round-3 sixteen-byte secret. Three vintages of one scheme, each lane
pinned and named.
