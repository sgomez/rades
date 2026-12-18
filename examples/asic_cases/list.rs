//! The cases, in the order they are signed: a case that builds on another comes after it.
#![allow(clippy::too_many_lines)]

use rades::DigestAlgorithm;

use super::{Case, Data, POLICY_TEXT, TIME, base64};

const S256: DigestAlgorithm = DigestAlgorithm::Sha256;
const S384: DigestAlgorithm = DigestAlgorithm::Sha384;
const S512: DigestAlgorithm = DigestAlgorithm::Sha512;

fn d(name: &str, mime: &str) -> Data {
    let bytes = if mime == "application/octet-stream" || mime.starts_with("image/") {
        (0..=255u8).chain(name.bytes()).collect()
    } else {
        format!("rades ASiC case data: {name}\n").into_bytes()
    };
    Data {
        name: name.to_owned(),
        mime: mime.to_owned(),
        bytes,
    }
}

fn hello() -> Vec<Data> {
    vec![d("hello.txt", "text/plain")]
}

fn policy() -> String {
    let hash = <sha2::Sha256 as sha2::Digest>::digest(POLICY_TEXT);
    format!("policy=1.2.3.4.5.6,policy-hash={}", base64(&hash))
}

struct List {
    cases: Vec<Case>,
}

impl List {
    #[allow(clippy::too_many_arguments)]
    fn c(
        &mut self,
        name: &'static str,
        form: &'static str,
        format: &'static str,
        level: &'static str,
        signer: &'static str,
        digest: DigestAlgorithm,
        data: Vec<Data>,
        options: &str,
    ) {
        let time = TIME + 600 * self.cases.len() as u64;
        self.cases.push(Case {
            name,
            form,
            format,
            level,
            signer,
            digest,
            time,
            data,
            options: options.to_owned(),
        });
    }
}

#[rustfmt::skip]
pub fn all() -> Vec<Case> {
    let mut l = List { cases: Vec::new() };
    let policy = policy();
    let attributes = format!("commitment=proof-of-origin,role=Jefa de compras,{policy}");
    let names = || vec![
        d("my file.txt", "text/plain"),
        d("señal ñ €.txt", "text/plain"),
        d("docs/sub/a.xml", "text/xml"),
        d("100% done.txt", "text/plain"),
    ];
    let mimes = || vec![
        d("report.pdf", "application/pdf"),
        d("image.png", "image/png"),
        d("data.json", "application/json"),
        d("blob.bin", "application/octet-stream"),
        d("trial.rades", "application/x-rades-trial"),
    ];

    // ASiC-S with CAdES.
    l.c("s-cades-rsa-256", "S", "CAdES", "B", "rsa", S256, hello(), "");
    l.c("s-cades-ec-384", "S", "CAdES", "B", "ecdsa", S384, vec![d("report.pdf", "application/pdf")], "");
    l.c("s-cades-rsa-512", "S", "CAdES", "B", "rsa", S512, vec![d("data.bin", "application/octet-stream")], "");
    l.c("s-cades-space", "S", "CAdES", "B", "rsa", S256, vec![d("my file.txt", "text/plain")], "");
    l.c("s-cades-non-ascii", "S", "CAdES", "B", "ecdsa", S256, vec![d("señal ñ €.txt", "text/plain")], "");
    l.c("s-cades-percent", "S", "CAdES", "B", "rsa", S256, vec![d("100% done.txt", "text/plain")], "");
    l.c("s-cades-unknown-mime", "S", "CAdES", "B", "rsa", S256, vec![d("trial.rades", "application/x-rades-trial")], "");
    l.c("s-cades-attributes", "S", "CAdES", "B", "rsa", S256, hello(), &format!("content-time-stamp,{attributes}"));
    l.c("s-cades-content-ts-ec", "S", "CAdES", "B", "ecdsa", S384, hello(), "content-time-stamp");
    l.c("s-cades-commitment", "S", "CAdES", "B", "ecdsa", S256, hello(), "commitment=proof-of-approval");
    l.c("s-cades-t", "S", "CAdES", "T", "rsa", S256, hello(), "");
    l.c("s-cades-t-512", "S", "CAdES", "T", "rsa", S512, vec![d("report.pdf", "application/pdf")], "content-time-stamp,role=Auditor");

    // ASiC-S with XAdES.
    l.c("s-xades-rsa-256", "S", "XAdES", "B", "rsa", S256, hello(), "");
    l.c("s-xades-ec-384", "S", "XAdES", "B", "ecdsa", S384, vec![d("report.pdf", "application/pdf")], "");
    l.c("s-xades-rsa-512", "S", "XAdES", "B", "rsa", S512, vec![d("data.bin", "application/octet-stream")], "");
    l.c("s-xades-space", "S", "XAdES", "B", "rsa", S256, vec![d("my file.txt", "text/plain")], "");
    l.c("s-xades-non-ascii", "S", "XAdES", "B", "ecdsa", S256, vec![d("señal ñ €.txt", "text/plain")], "");
    l.c("s-xades-percent", "S", "XAdES", "B", "rsa", S256, vec![d("100% done.txt", "text/plain")], "");
    l.c("s-xades-unknown-mime", "S", "XAdES", "B", "rsa", S256, vec![d("trial.rades", "application/x-rades-trial")], "");
    l.c("s-xades-attributes", "S", "XAdES", "B", "rsa", S256, hello(), &format!("content-time-stamp,{attributes}"));
    l.c("s-xades-content-ts-ec", "S", "XAdES", "B", "ecdsa", S256, hello(), "content-time-stamp");

    // ASiC-E with XAdES.
    l.c("e-xades-one-rsa-256", "E", "XAdES", "B", "rsa", S256, hello(), "");
    l.c("e-xades-two-ec-256", "E", "XAdES", "B", "ecdsa", S256, vec![d("hello.txt", "text/plain"), d("data.bin", "application/octet-stream")], "");
    l.c("e-xades-ec-512", "E", "XAdES", "B", "ecdsa", S512, hello(), "");
    l.c("e-xades-names", "E", "XAdES", "B", "rsa", S384, names(), "");
    l.c("e-xades-mimes", "E", "XAdES", "B", "rsa", S256, mimes(), "");
    l.c("e-xades-attributes", "E", "XAdES", "B", "ecdsa", S256, names(), &format!("content-time-stamp,{attributes}"));
    l.c("e-xades-content-ts", "E", "XAdES", "B", "rsa", S512, mimes(), "content-time-stamp");
    l.c("e-xades-role", "E", "XAdES", "B", "rsa", S256, hello(), "role=Señora ñ & <co>");

    // Co-signatures (O-06).
    l.c("co-s-cades", "S", "CAdES", "B", "ecdsa", S256, vec![], "cosign-of=s-cades-rsa-256");
    l.c("co-s-cades-rsa", "S", "CAdES", "B", "rsa", S512, vec![], "cosign-of=s-cades-ec-384");
    l.c("co-s-cades-attributes", "S", "CAdES", "B", "ecdsa", S256, vec![], &format!("cosign-of=s-cades-space,content-time-stamp,{attributes}"));
    l.c("co-s-xades", "S", "XAdES", "B", "ecdsa", S256, vec![], "cosign-of=s-xades-rsa-256");
    l.c("co-s-xades-percent", "S", "XAdES", "B", "rsa", S256, vec![], "cosign-of=s-xades-percent");
    l.c("co-e-xades", "E", "XAdES", "B", "ecdsa", S256, vec![], "cosign-of=e-xades-two-ec-256");
    l.c("co-e-xades-names", "E", "XAdES", "B", "rsa", S256, vec![], "cosign-of=e-xades-names,role=Revisor");
    l.c("co-co-e-xades", "E", "XAdES", "B", "rsa", S384, vec![], "cosign-of=co-e-xades");
    l.c("add-e-xades", "E", "XAdES", "B", "rsa", S256, vec![d("extra/new file.txt", "text/plain")], "cosign-of=e-xades-one-rsa-256,add-data");
    l.c("add-e-xades-two", "E", "XAdES", "B", "ecdsa", S256, vec![d("más.txt", "text/plain"), d("more.pdf", "application/pdf")], "cosign-of=e-xades-mimes,add-data");

    // Augmentation to B-T (O-11).
    l.c("aug-s-cades-ec", "S", "CAdES", "T", "rsa", S256, vec![], "augment-of=s-cades-ec-384");
    l.c("aug-s-cades-content-ts-ec", "S", "CAdES", "T", "rsa", S384, vec![], "augment-of=s-cades-content-ts-ec");
    l.c("aug-s-cades-two", "S", "CAdES", "T", "rsa", S256, vec![], "augment-of=co-s-cades");
    l.c("co-s-cades-t", "S", "CAdES", "T", "rsa", S256, vec![], "cosign-of=aug-s-cades-ec");
    l.c("aug-s-xades-rsa", "S", "XAdES", "T", "rsa", S384, vec![], "augment-of=s-xades-rsa-256");
    l.c("aug-s-xades-attributes", "S", "XAdES", "T", "rsa", S256, vec![], "augment-of=s-xades-attributes");
    l.c("aug-s-xades-ec", "S", "XAdES", "T", "rsa", S256, vec![], "augment-of=s-xades-ec-384");
    l.c("aug-s-xades-two", "S", "XAdES", "T", "rsa", S256, vec![], "augment-of=co-s-xades");
    l.c("aug-s-xades-non-ascii", "S", "XAdES", "T", "rsa", S512, vec![], "augment-of=s-xades-non-ascii");
    l.c("aug-e-xades-one", "E", "XAdES", "T", "rsa", S256, vec![], "augment-of=e-xades-one-rsa-256");
    l.c("aug-e-xades-names", "E", "XAdES", "T", "rsa", S512, vec![], "augment-of=co-e-xades-names");
    l.c("aug-e-xades-ec", "E", "XAdES", "T", "rsa", S256, vec![], "augment-of=e-xades-two-ec-256");
    l.c("aug-e-xades-attributes", "E", "XAdES", "T", "rsa", S256, vec![], "augment-of=e-xades-attributes");
    l.c("aug-e-xades-two", "E", "XAdES", "T", "rsa", S384, vec![], "augment-of=co-e-xades");
    l.c("aug-e-xades-add", "E", "XAdES", "T", "rsa", S256, vec![], "augment-of=add-e-xades-two");

    // DSS-made containers: co-signed and augmented.
    l.c("dss-s-cades-co", "S", "CAdES", "B", "ecdsa", S256, vec![], &format!("foreign=dss-s-cades.asics,{attributes}"));
    l.c("dss-s-xades-co", "S", "XAdES", "B", "ecdsa", S256, vec![], "foreign=dss-s-xades.asics");
    l.c("dss-e-one-co", "E", "XAdES", "B", "ecdsa", S256, vec![], "foreign=dss-e-xades-one.asice");
    l.c("dss-e-two-co", "E", "XAdES", "B", "rsa", S256, vec![], "foreign=dss-e-xades-two.asice,content-time-stamp");
    l.c("dss-e-one-add", "E", "XAdES", "B", "rsa", S256, vec![d("añadido.txt", "text/plain")], "foreign=dss-e-xades-one.asice,add-data");
    l.c("dss-s-cades-t", "S", "CAdES", "T", "rsa", S256, vec![], "foreign=dss-s-cades.asics,augment-of=foreign");
    l.c("dss-s-xades-t", "S", "XAdES", "T", "rsa", S256, vec![], "foreign=dss-s-xades.asics,augment-of=foreign");
    l.c("dss-e-one-t", "E", "XAdES", "T", "rsa", S384, vec![], "foreign=dss-e-xades-one.asice,augment-of=foreign");
    l.c("dss-e-two-t", "E", "XAdES", "T", "rsa", S256, vec![], "foreign=dss-e-xades-two.asice,augment-of=foreign");
    l.c("aug-dss-s-cades-co", "S", "CAdES", "T", "rsa", S256, vec![], "augment-of=dss-s-cades-co");
    l.c("aug-dss-s-xades-co", "S", "XAdES", "T", "rsa", S256, vec![], "augment-of=dss-s-xades-co");
    l.c("aug-dss-e-two-co", "E", "XAdES", "T", "rsa", S256, vec![], "augment-of=dss-e-two-co");
    l.c("aug-dss-e-one-add", "E", "XAdES", "T", "rsa", S256, vec![], "augment-of=dss-e-one-add");
    l.cases
}

/// Cases rades must refuse; not written.
#[rustfmt::skip]
pub fn refused() -> Vec<Case> {
    let mut l = List { cases: Vec::new() };
    l.c("refuse-s-cades-subdir", "S", "CAdES", "B", "rsa", S256, vec![d("docs/sub/a.xml", "text/xml")], "");
    l.c("refuse-s-xades-subdir", "S", "XAdES", "B", "rsa", S256, vec![d("docs/sub/a.xml", "text/xml")], "");
    l.c("refuse-s-xades-in-cades", "S", "XAdES", "B", "rsa", S256, vec![], "cosign-of=co-s-cades");
    l.c("refuse-e-add-repeated-name", "E", "XAdES", "B", "rsa", S256, vec![d("HELLO.txt", "text/plain")], "cosign-of=e-xades-one-rsa-256,add-data");
    l.cases
}
