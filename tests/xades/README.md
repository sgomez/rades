# XAdES golden vectors

XAdES B-B signatures made by `tests/dss_xades_bb.rs` with the test PKI over `hello.txt`, `data.bin` (every byte value) or both, enveloped or detached. `manifest.tsv` is what DSS says of each one; `oracles/dss/CompareXades.java` signs the same cases with DSS and compares the fields (`oracles/README.md`). The `-tampered-` copies have one byte changed in the content or in a signed property. A detached one has its content in the manifest's fourth column, a list separated by commas; `digest:SHA-256:<file>` gives DSS only the digest.
