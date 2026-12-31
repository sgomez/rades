export PATH := env_var_or_default('HOME', '') / ".cargo/bin:" + env_var('PATH')

_default:
    @just --list

# What the CI runs.
check: fmt-check (file-tokens "--all") lint doc test

fmt:
    cargo fmt

fmt-check:
    cargo fmt --check

# Files over 5,000 tokens: the staged ones, or every tracked one with `--all`.
file-tokens *flags:
    scripts/check-file-tokens.sh {{ flags }}

lint:
    cargo clippy --all-targets -- -D warnings

# Fails on rustdoc warnings, which docs.rs would show.
doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --quiet

test:
    cargo test --quiet

# Builds the crate from its package, as crates.io will.
package:
    cargo publish --dry-run --quiet

# The library on its `rust-version`; the tests may need a newer Rust.
msrv:
    #!/usr/bin/env sh
    set -eu
    version=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)
    rustup toolchain install "$version" --profile minimal
    cargo +"$version" check --lib

# Advisories, licenses and sources of the dependencies (`deny.toml`).
deny:
    cargo deny check

# Mutates the code and reports the mutants the tests miss (`.cargo/mutants.toml`); slow.
[positional-arguments]
mutants *args:
    cargo mutants "$@"

test-one filter:
    cargo test --quiet {{ filter }}

# Rewrites the golden vectors one test at a time in name order, so one derived from another follows it.
bless filter="":
    RADES_BLESS=1 cargo test --quiet {{ filter }} -- --test-threads=1

# Every oracle over the manifest of each signature directory; needs JBang and Java 17+.
oracles:
    jbang oracles/dss/Dss.java oracles/dss/policy.xml tests/pki/root.crt tests/pki/intermediate.crt tests/pki tests/autofirma tests/cades tests/dss tests/pades tests/pades-copies tests/xades tests/asic tests/jades
    jbang oracles/dss/Dss.java oracles/dss/policy.xml tests/revocation/root.crt tests/revocation/ca.crt tests/revocation
    jbang oracles/dss/Compare.java tests/pki tests/dss
    jbang oracles/dss/ComparePades.java tests/pki tests/pades tests/pades-copies
    jbang oracles/dss/CompareXades.java tests/pki tests/xades
    jbang oracles/dss/CompareAsic.java selftest tests/pki oracles/dss/policy.xml
    jbang oracles/dss/CompareAsic.java compare tests/pki tests/asic
    jbang oracles/dss/CompareJades.java selftest tests/pki oracles/dss/policy.xml
    jbang oracles/dss/CompareJades.java compare tests/pki tests/jades
    jbang oracles/autofirma/AutoFirma.java tests/pki tests/autofirma tests/cades tests/pades tests/pades-copies tests/xades
    jbang oracles/verapdf/VeraPdf.java tests/pdfa

# Canonicalizes libxml2's C14N cases and the W3C's C14N 1.1 vectors, fetched pinned into `dir`.
c14n-vectors dir:
    scripts/c14n-vectors.sh {{ dir }}
    RADES_C14N_VECTORS={{ dir }} cargo test --quiet --lib xml::tests::vectors -- --ignored --nocapture

# Runs NIST's PKITS against path validation, fetched into `dir`; prints the totals and the reason of each exclusion.
pkits dir:
    scripts/pkits.sh {{ dir }}
    RADES_PKITS={{ dir }}/data cargo test --release --test integration -- pkits:: --ignored --nocapture

# Opens and signs the PDFs of a DSS checkout, then has DSS judge them; needs OpenSSL, JBang and Java 17+.
dss-pdfs checkout out:
    RADES_DSS_PDFS={{ checkout }} RADES_DSS_OUT={{ out }} cargo test --release --test integration -- dss_pdfs:: --ignored --nocapture
    jbang oracles/dss/Corpus.java oracles/dss/policy.xml tests/pki/root.crt tests/pki/intermediate.crt {{ out }}

# Opens, matches and validates the XML signatures of a DSS checkout, never committing them; prints the totals and each failure. Needs JBang and Java 17+.
dss-xades checkout:
    jbang oracles/dss/CorpusXades.java {{ checkout }} target/dss-xades.tsv
    RADES_DSS_XADES={{ checkout }} RADES_DSS_VERDICTS={{ justfile_directory() }}/target/dss-xades.tsv cargo test --release --test integration -- dss_xades:: --ignored --nocapture
    RADES_DSS_XADES={{ checkout }} cargo test --release --lib xml::tests::corpus -- --ignored --nocapture

# Opens every ZIP of a DSS checkout as ASiC, decodes its signature files, rewrites it and validates the ASiC-E with CAdES, never committing them; prints the totals and the reason of each file left out.
dss-asic checkout:
    RADES_DSS_ASIC={{ checkout }} cargo test --release --test integration -- dss_asic:: --ignored --nocapture
    RADES_DSS_ASIC={{ checkout }} cargo test --release --lib asic:: -- --ignored --nocapture --test-threads=1

# Opens every JWS of a DSS checkout and matches what DSS's tests expect of it, never committing them; prints the totals and the reason of each mismatch.
dss-jades checkout:
    RADES_DSS_JADES={{ checkout }} cargo test --release --test integration -- dss_jades:: --ignored --nocapture

# Reads every CMS and JWS file of a DSS checkout, never committing them; prints the totals and the reason of each failure.
dss-cms checkout:
    RADES_DSS_CMS={{ checkout }} cargo test --release --test integration -- dss_cms:: --ignored --nocapture

# Looks at what the revisions of the PDFs of `dss-cms` changed, never committing them; prints the totals and each finding about changes, which needs a reason.
dss-revisions checkout:
    RADES_DSS_REVISIONS={{ checkout }} cargo test --release --test integration -- dss_revisions:: --ignored --nocapture

# Gathers one signed PDF of each kind and the images of every stamp, for a person to check; needs JBang and Java 17+.
human-run out:
    jbang oracles/pdfbox/HumanRun.java tests {{ out }}
