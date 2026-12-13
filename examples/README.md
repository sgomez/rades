# Trial of visible signatures and encrypted PDFs

Throwaway code of [#179](https://github.com/sgomez/rades/issues/179), never merged. DSS's files are read from a checkout and never copied here.

```sh
jbang oracles/trial/Inputs.java <inputs>
cargo run --release --example visible_encrypted <inputs> <output> [DSS checkout]
jbang oracles/trial/Judge.java oracles/dss/policy.xml tests/pki <output>
jbang oracles/trial/CompareDss.java tests/pki <inputs> <output> <DSS's output>
jbang oracles/trial/Render.java <images> <pdf>[=<password>]...
```

The test TSA needs `openssl`.
