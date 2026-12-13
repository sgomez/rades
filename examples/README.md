# PAdES trial

Throwaway code of [#131](https://github.com/sgomez/rades/issues/131), never merged. DSS's files are read from a checkout and never copied here.

```sh
cargo run --release --example pades_cases <cases>
cargo run --release --example pades_corpus <DSS test directory> <corpus>
jbang oracles/dss/ComparePades.java validate tests/pki oracles/dss/policy.xml <cases or corpus>
jbang oracles/dss/ComparePades.java earlier tests/pki oracles/dss/policy.xml <cases or corpus>
jbang oracles/dss/ComparePades.java compare tests/pki <cases>
```

The output directories must exist. The test TSA needs `openssl`.
