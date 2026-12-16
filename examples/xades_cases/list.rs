//! The cases, in the order they are signed: a case that builds on another comes after it.
#![allow(clippy::too_many_lines)]

use rades::DigestAlgorithm;
use rades::xades::Canonicalization;

use super::{Case, Detached, POLICY_TEXT, TIME, base64};

const S256: DigestAlgorithm = DigestAlgorithm::Sha256;
const S384: DigestAlgorithm = DigestAlgorithm::Sha384;
const S512: DigestAlgorithm = DigestAlgorithm::Sha512;
const C10: Canonicalization = Canonicalization::Inclusive10;
const C10C: Canonicalization = Canonicalization::Inclusive10WithComments;
const C11: Canonicalization = Canonicalization::Inclusive11;
const C11C: Canonicalization = Canonicalization::Inclusive11WithComments;
const EXC: Canonicalization = Canonicalization::Exclusive;
const EXCC: Canonicalization = Canonicalization::ExclusiveWithComments;

#[allow(clippy::too_many_arguments)]
fn c(
    name: &'static str,
    packaging: &'static str,
    level: &'static str,
    signer: &'static str,
    digest: DigestAlgorithm,
    c14n: Canonicalization,
    input: &'static str,
    options: &str,
) -> Case {
    let chained = ["cosign-of", "countersign-of", "augment-of"]
        .iter()
        .any(|k| options.contains(k));
    Case {
        name,
        packaging,
        level,
        signer,
        digest,
        c14n,
        time: if chained { TIME + 3600 } else { TIME },
        input: if chained { "" } else { input },
        options: options.to_owned(),
        detached: Vec::new(),
    }
}

fn policy() -> String {
    let hash = <sha2::Sha256 as sha2::Digest>::digest(POLICY_TEXT);
    format!("policy=1.2.3.4.5.6,policy-hash={}", base64(&hash))
}

fn file(ext: &'static str, mime: &'static str, text: &str, by_digest: bool) -> Detached {
    Detached {
        ext,
        mime,
        bytes: text.as_bytes().to_vec(),
        by_digest,
    }
}

fn detached(mut case: Case, files: Vec<Detached>) -> Case {
    case.detached = files;
    case
}

const P: &str = "plain.input.xml";
const BIN: &str = "binary.input.bin";

#[rustfmt::skip]
pub fn all() -> Vec<Case> {
    let policy = policy();
    let all_options = format!(
        "enveloped-form=open,chain,keyinfo-signed,{policy},commitment=proof-of-approval,role=Director de compras,place=Sevilla/ES"
    );
    let txt = |n: u8| file("txt", "text/plain", &format!("detached file number {n}\n"), false);
    let xml = file("xml", "text/xml", "<?xml version=\"1.0\"?>\n<foreign xmlns=\"urn:f\">by digest</foreign>\n", true);
    let mut cases = vec![
        // Algorithms and canonicalizations, enveloped.
        c("env-rsa-256-c11-alone", "enveloped", "B", "rsa", S256, C11, P, "enveloped-form=alone"),
        c("env-rsa-384-c10-open", "enveloped", "B", "rsa", S384, C10, P, "enveloped-form=open"),
        c("env-rsa-512-exc-alone", "enveloped", "B", "rsa", S512, EXC, P, "enveloped-form=alone"),
        c("env-pss-256-c11c-open", "enveloped", "B", "rsa-pss", S256, C11C, P, "enveloped-form=open"),
        c("env-pss-384-c10c-alone", "enveloped", "B", "rsa-pss", S384, C10C, P, "enveloped-form=alone"),
        c("env-pss-512-excc-open", "enveloped", "B", "rsa-pss", S512, EXCC, P, "enveloped-form=open"),
        c("env-ec-256-exc-open", "enveloped", "B", "ecdsa", S256, EXC, P, "enveloped-form=open"),
        c("env-ec-384-c11-alone", "enveloped", "B", "ecdsa", S384, C11, P, "enveloped-form=alone"),
        c("env-ec-512-c10-open", "enveloped", "B", "ecdsa", S512, C10, P, "enveloped-form=open"),
        // Enveloping.
        c("ening-xml-rsa-256-c11", "enveloping", "B", "rsa", S256, C11, P, ""),
        c("ening-xml-pss-384-exc", "enveloping", "B", "rsa-pss", S384, EXC, P, ""),
        c("ening-xml-ec-512-c10c", "enveloping", "B", "ecdsa", S512, C10C, P, ""),
        c("ening-bin-rsa-512", "enveloping", "B", "rsa", S512, C11, BIN, ""),
        c("ening-bin-ec-256", "enveloping", "B", "ecdsa", S256, EXC, BIN, "chain"),
        c("ening-bin-pss-256", "enveloping", "B", "rsa-pss", S256, C10, BIN, ""),
        // Detached.
        detached(c("det-rsa-256-one", "detached", "B", "rsa", S256, C11, "", ""), vec![txt(1)]),
        detached(c("det-ec-384-two", "detached", "B", "ecdsa", S384, EXC, "", ""), vec![txt(1), txt(2)]),
        detached(c("det-pss-512-digest", "detached", "B", "rsa-pss", S512, C10, "", "chain"), vec![txt(1), xml.clone(), txt(3)]),
        detached(c("det-rsa-256-xml-digest", "detached", "B", "rsa", S256, C11, "", ""), vec![xml.clone()]),
        // Internally detached.
        c("int-rsa-256-c11", "internally-detached", "B", "rsa", S256, C11, P, "target=h1,parent=s1"),
        c("int-ec-256-exc", "internally-detached", "B", "ecdsa", S256, EXC, P, "target=l1"),
        c("int-pss-384-c10", "internally-detached", "B", "rsa-pss", S384, C10, P, "target=h1,parent=s1"),
        // Options.
        c("opt-chain", "enveloped", "B", "rsa", S256, C11, P, "enveloped-form=open,chain"),
        c("opt-keyinfo", "enveloped", "B", "ecdsa", S256, C11, P, "enveloped-form=open,keyinfo-signed"),
        c("opt-policy", "enveloped", "B", "rsa", S256, C11, P, &format!("enveloped-form=open,{policy}")),
        c("opt-commit-origin", "enveloped", "B", "rsa", S256, EXC, P, "enveloped-form=open,commitment=proof-of-origin"),
        c("opt-commit-receipt", "enveloping", "B", "ecdsa", S256, C11, P, "commitment=proof-of-receipt"),
        detached(c("opt-commit-delivery", "detached", "B", "rsa", S256, C11, "", "commitment=proof-of-delivery"), vec![txt(1)]),
        c("opt-commit-sender", "internally-detached", "B", "rsa", S256, C11, P, "target=h1,parent=s1,commitment=proof-of-sender"),
        c("opt-commit-creation", "enveloped", "B", "rsa-pss", S256, C11, P, "enveloped-form=alone,commitment=proof-of-creation"),
        c("opt-role", "enveloped", "B", "rsa", S256, C11, P, "enveloped-form=open,role=Jefa de sección"),
        c("opt-place", "enveloped", "B", "ecdsa", S256, C11, P, "enveloped-form=open,place=Málaga/ES"),
        c("opt-content-ts", "enveloped", "B", "rsa", S256, C11, P, "enveloped-form=open,content-time-stamp"),
        c("opt-content-ts-keyinfo", "enveloping", "B", "rsa", S256, EXC, BIN, "keyinfo-signed,content-time-stamp"),
        detached(c("opt-content-ts-det", "detached", "B", "ecdsa", S384, C11, "", "content-time-stamp"), vec![txt(1), txt(2)]),
        c("opt-all", "enveloped", "B", "ecdsa", S384, C11, P, &all_options),
        c("opt-all-ening", "enveloping", "B", "rsa", S256, EXC, P, &all_options.replace("enveloped-form=open,", "")),
        // B-T.
        c("t-env-rsa", "enveloped", "T", "rsa", S256, C11, P, "enveloped-form=open"),
        c("t-env-content-ts", "enveloped", "T", "ecdsa", S256, EXC, P, "enveloped-form=alone,content-time-stamp"),
        c("t-ening-xml", "enveloping", "T", "ecdsa", S384, C11, P, ""),
        c("t-ening-bin", "enveloping", "T", "rsa-pss", S512, EXC, BIN, "chain"),
        detached(c("t-det", "detached", "T", "rsa-pss", S256, C11, "", ""), vec![txt(1)]),
        c("t-int", "internally-detached", "T", "rsa", S384, C11, P, "target=h1,parent=s1,keyinfo-signed"),
        c("t-all", "enveloped", "T", "rsa", S512, C11, P, &format!("{all_options},content-time-stamp")),
        // Co-signatures.
        c("co-env", "enveloped", "B", "ecdsa", S256, C11, "", "enveloped-form=open,cosign-of=env-rsa-384-c10-open"),
        c("co-env-alone", "enveloped", "B", "rsa", S256, EXC, "", "enveloped-form=alone,cosign-of=env-ec-256-exc-open"),
        c("co-int", "internally-detached", "B", "rsa", S256, C11, "", "target=l1,parent=s1,cosign-of=int-rsa-256-c11"),
        c("co-ening", "enveloping", "B", "ecdsa", S256, C11, "", "cosign-of=ening-xml-rsa-256-c11"),
        c("co-ening-bin", "enveloping", "B", "rsa", S384, EXC, "", "cosign-of=ening-bin-ec-256"),
        c("co-det", "detached", "B", "rsa", S256, EXC, "", "cosign-of=det-ec-384-two"),
        c("co-co-env", "enveloped", "T", "rsa-pss", S256, C11, "", "enveloped-form=open,cosign-of=co-env"),
        // Countersignatures.
        c("cs-env", "enveloped", "B", "ecdsa", S256, EXC, "", "countersign-of=env-rsa-256-c11-alone"),
        c("cs-ening", "enveloping", "B", "rsa", S256, C11, "", "countersign-of=ening-xml-pss-384-exc"),
        c("cs-det", "detached", "B", "rsa-pss", S384, C10, "", "countersign-of=det-rsa-256-one"),
        c("cs-nested", "enveloped", "B", "rsa", S256, C11, "", "countersign-of=cs-env"),
        c("cs-of-t", "enveloped", "B", "ecdsa", S256, EXC, "", "countersign-of=t-env-rsa"),
        c("cs-at-t", "enveloped", "T", "rsa", S256, C11, "", "countersign-of=env-ec-384-c11-alone"),
        c("cs-options", "enveloped", "B", "rsa", S256, C11, "", "countersign-of=int-ec-256-exc,role=Auditor,commitment=proof-of-approval"),
        // B to T.
        c("aug-env", "enveloped", "T", "rsa", S256, C11, "", "augment-of=env-rsa-512-exc-alone"),
        c("aug-ening", "enveloping", "T", "ecdsa", S512, C11, "", "augment-of=ening-xml-ec-512-c10c"),
        c("aug-det", "detached", "T", "ecdsa", S384, C11, "", "augment-of=det-ec-384-two"),
        c("aug-int", "internally-detached", "T", "rsa-pss", S384, C10, "", "augment-of=int-pss-384-c10"),
        c("aug-cs", "enveloped", "T", "rsa", S256, C11, "", "augment-of=cs-env"),
    ];
    cases.extend(awkward());
    cases
}

#[rustfmt::skip]
fn awkward() -> Vec<Case> {
    vec![
        c("in-no-declaration", "enveloped", "B", "rsa", S256, C11, "no-declaration.input.xml", "enveloped-form=alone"),
        c("in-bom", "enveloped", "B", "ecdsa", S256, C10, "bom.input.xml", "enveloped-form=open,parent=f,role=Señora ñ"),
        c("in-latin1", "enveloped", "B", "rsa", S256, C11, "latin1.input.xml", "enveloped-form=open,parent=f,place=Logroño/ES"),
        c("in-latin1-int", "internally-detached", "B", "rsa", S256, EXC, "latin1.input.xml", "target=b,parent=f"),
        c("in-prefixes", "enveloped", "B", "rsa", S256, C11, "prefixes.input.xml", "enveloped-form=open,parent=s1"),
        c("in-prefixes-int", "internally-detached", "B", "ecdsa", S256, C10, "prefixes.input.xml", "target=c1,parent=s1"),
        c("in-misc", "enveloped", "B", "rsa", S256, C11C, "misc.input.xml", "enveloped-form=alone,parent=g"),
        c("in-misc-exc", "enveloped", "B", "rsa", S256, EXCC, "misc.input.xml", "enveloped-form=open"),
        c("in-misc-int", "internally-detached", "B", "rsa", S256, C10, "misc.input.xml", "target=e1"),
        c("in-xml-attrs-c10", "internally-detached", "B", "rsa", S256, C10, "xml-attributes.input.xml", "target=p1,parent=sg"),
        c("in-xml-attrs-c11", "internally-detached", "B", "rsa", S256, C11, "xml-attributes.input.xml", "target=p1,parent=sg"),
        c("in-xml-attrs-env", "enveloped", "B", "ecdsa", S256, C10, "xml-attributes.input.xml", "enveloped-form=open,parent=sg"),
        c("in-empty-root", "enveloped", "B", "rsa", S256, C11, "empty-root.input.xml", "enveloped-form=alone"),
        c("in-qnames", "enveloped", "B", "rsa", S256, C11, "qnames.input.xml", "enveloped-form=alone"),
        c("in-qnames-int", "internally-detached", "B", "rsa", S256, C10, "qnames.input.xml", "target=v1"),
        c("in-crlf", "enveloped", "B", "rsa", S256, C11, "crlf.input.xml", "enveloped-form=open"),
        c("ening-misc", "enveloping", "B", "rsa", S256, C11, "misc.input.xml", ""),
        c("ening-latin1", "enveloping", "B", "rsa", S256, C10, "latin1.input.xml", ""),
        c("ening-prefixes", "enveloping", "B", "ecdsa", S256, EXC, "prefixes.input.xml", ""),
        c("ening-xml-attrs", "enveloping", "B", "rsa", S256, C11, "xml-attributes.input.xml", ""),
    ]
}

/// Cases rades must refuse; not written.
#[rustfmt::skip]
pub fn refused() -> Vec<Case> {
    vec![
        c("refuse-empty-parent", "enveloped", "B", "rsa", S256, C11, "empty-parent.input.xml", "enveloped-form=open,parent=slot"),
        c("refuse-cosign-alone", "enveloped", "B", "rsa", S256, C11, "", "enveloped-form=open,cosign-of=env-rsa-256-c11-alone"),
        c("refuse-sign-inside-target", "internally-detached", "B", "rsa", S256, C11, P, "target=root"),
    ]
}
