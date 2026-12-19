//! XAdES commitment types for some signed data objects, named by position.

use crate::common;

use rades::xades::{
    self, AgeOptions, AgePackaging, CommitmentScope, Detached, Document, EnvelopedForm, Object,
    Options, PendingSignature, Root,
};
use rades::{
    CommitmentType, CommitmentTypeIndication, DigestAlgorithm, Error, SignatureAlgorithm,
    SigningTime,
};

const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA384: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384);
const TIME: u64 = 1_792_584_000;

fn origin() -> CommitmentTypeIndication {
    CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin)
}

fn receipt() -> CommitmentTypeIndication {
    CommitmentTypeIndication::new(CommitmentType::ProofOfReceipt)
}

fn time(offset: u64) -> SigningTime {
    SigningTime::from_unix_seconds(TIME + offset).unwrap()
}

fn finish(pending: PendingSignature) -> Vec<u8> {
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn enveloping(count: usize, options: &Options) -> Result<Vec<u8>, Error> {
    let objects: Vec<Object> = (0..count)
        .map(|_| Object::new("text/plain", b"x"))
        .collect();
    xades::sign_enveloping_all(
        &objects,
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(0),
        options,
    )
    .map(finish)
}

/// What the commitments of the signature at `index` cover, with the `#Id` of each reference.
fn scopes(xml: &[u8], index: usize) -> (Vec<CommitmentScope>, Vec<String>) {
    let document = Document::open(xml).unwrap();
    let signature = &document.signatures()[index];
    assert_eq!(signature.unmatched_object_references(), [""; 0]);
    let ids = signature
        .references()
        .iter()
        .filter_map(|r| r.id().map(|id| format!("#{id}")))
        .collect();
    (signature.commitment_scopes().to_vec(), ids)
}

fn objects(of: &[&str]) -> CommitmentScope {
    CommitmentScope::Objects(of.iter().map(|s| (*s).to_owned()).collect())
}

#[test]
fn positions_are_written_as_the_references_ids_in_the_order_given() {
    let options = Options::default().commitment_type_for_objects(origin(), [2, 0]);
    let xml = enveloping(3, &options).unwrap();
    let (scopes, ids) = scopes(&xml, 0);
    assert_eq!(scopes, [objects(&[&ids[2], &ids[0]])]);
}

#[test]
fn commitments_for_all_objects_and_for_some_go_in_one_signature() {
    let options = Options::default()
        .commitment_type(origin())
        .commitment_type_for_objects(receipt(), [1])
        .commitment_type_for_objects(
            CommitmentTypeIndication::new(CommitmentType::ProofOfSender),
            [],
        );
    let xml = enveloping(2, &options).unwrap();
    let (scopes, ids) = scopes(&xml, 0);
    assert_eq!(
        scopes,
        [
            CommitmentScope::AllSignedObjects,
            objects(&[&ids[1]]),
            CommitmentScope::AllSignedObjects
        ]
    );
}

#[test]
fn a_position_past_the_objects_is_refused() {
    let options = Options::default().commitment_type_for_objects(origin(), [0, 2]);
    assert_eq!(
        enveloping(2, &options).unwrap_err(),
        Error::CommitmentObjectOutOfRange {
            position: 2,
            objects: 2
        }
    );
}

#[test]
fn an_object_named_twice_is_refused() {
    let options = Options::default().commitment_type_for_objects(origin(), [1, 0, 1]);
    assert_eq!(
        enveloping(2, &options).unwrap_err(),
        Error::CommitmentObjectRepeated { position: 1 }
    );
}

#[test]
fn the_same_object_in_two_commitments_is_fine() {
    let options = Options::default()
        .commitment_type_for_objects(origin(), [0])
        .commitment_type_for_objects(receipt(), [0]);
    let xml = enveloping(1, &options).unwrap();
    let (scopes, ids) = scopes(&xml, 0);
    assert_eq!(scopes, [objects(&[&ids[0]]), objects(&[&ids[0]])]);
}

#[test]
fn the_signed_key_info_is_never_an_object() {
    let options = Options::default()
        .sign_key_info(true)
        .commitment_type_for_objects(origin(), [1]);
    assert_eq!(
        enveloping(1, &options).unwrap_err(),
        Error::CommitmentObjectOutOfRange {
            position: 1,
            objects: 1
        }
    );
    let options = Options::default()
        .sign_key_info(true)
        .commitment_type_for_objects(origin(), [1]);
    let xml = enveloping(2, &options).unwrap();
    let (scopes, ids) = scopes(&xml, 0);
    assert_eq!(scopes, [objects(&[&ids[1]])]);
    assert!(!ids[1].contains("r-key"));
}

#[test]
fn detached_signatures_count_the_references_given() {
    let references = [
        Detached::from_bytes("a.txt", "text/plain", b"a"),
        Detached::from_bytes("b.txt", "text/plain", b"b"),
    ];
    let sign = |options: &Options| {
        xades::sign_detached(
            &references,
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(0),
            options,
        )
        .map(finish)
    };
    let xml = sign(&Options::default().commitment_type_for_objects(origin(), [1])).unwrap();
    let (scopes, ids) = scopes(&xml, 0);
    assert_eq!(scopes, [objects(&[&ids[1]])]);
    assert_eq!(
        sign(&Options::default().commitment_type_for_objects(origin(), [2])).unwrap_err(),
        Error::CommitmentObjectOutOfRange {
            position: 2,
            objects: 2
        }
    );
}

#[test]
fn a_manifest_has_one_object_whatever_it_lists() {
    let members = [
        Detached::from_bytes("a.txt", "text/plain", b"a"),
        Detached::from_bytes("b.txt", "text/plain", b"b"),
    ];
    let sign = |position| {
        xades::sign_manifest(
            &members,
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(0),
            &Options::default().commitment_type_for_objects(origin(), [position]),
        )
        .map(finish)
    };
    let (scopes, ids) = scopes(&sign(0).unwrap(), 0);
    assert_eq!(scopes, [objects(&[&ids[0]])]);
    assert_eq!(
        sign(1).unwrap_err(),
        Error::CommitmentObjectOutOfRange {
            position: 1,
            objects: 1
        }
    );
}

const DOCUMENT: &[u8] = b"<doc xmlns=\"urn:example\"><a xml:id=\"a1\">Hello</a></doc>";

#[test]
fn an_enveloped_signature_has_one_object() {
    let sign = |position| {
        Document::open(DOCUMENT)?
            .sign_enveloped(
                EnvelopedForm::Alone,
                "text/xml",
                &common::certificate("signer-rsa"),
                RSA_SHA256,
                time(0),
                &Options::default().commitment_type_for_objects(origin(), [position]),
            )
            .map(finish)
    };
    let (scopes, ids) = scopes(&sign(0).unwrap(), 0);
    assert_eq!(scopes, [objects(&[&ids[0]])]);
    assert_eq!(
        sign(1).unwrap_err(),
        Error::CommitmentObjectOutOfRange {
            position: 1,
            objects: 1
        }
    );
}

#[test]
fn an_internally_detached_signature_has_one_object() {
    let sign = |position| {
        Document::open(DOCUMENT)?
            .sign_internally_detached(
                "a1",
                "text/xml",
                &common::certificate("signer-rsa"),
                RSA_SHA256,
                time(0),
                &Options::default().commitment_type_for_objects(origin(), [position]),
            )
            .map(finish)
    };
    let (scopes, ids) = scopes(&sign(0).unwrap(), 0);
    assert_eq!(scopes, [objects(&[&ids[0]])]);
    assert_eq!(
        sign(1).unwrap_err(),
        Error::CommitmentObjectOutOfRange {
            position: 1,
            objects: 1
        }
    );
}

#[test]
fn a_co_signature_names_only_its_own_references() {
    let first = enveloping(2, &Options::default()).unwrap();
    let co_sign = |position| {
        let pending = Document::open(&first)?.co_sign_enveloping(
            Root::new("signers"),
            &common::certificate("signer-ecdsa"),
            ECDSA_SHA384,
            time(3600),
            &Options::default().commitment_type_for_objects(origin(), [position]),
        )?;
        let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
        pending.complete(&[value])
    };
    let signed = co_sign(1).unwrap();
    let (earlier, earlier_ids) = scopes(&signed, 0);
    let (later, later_ids) = scopes(&signed, 1);
    assert_eq!(earlier, [] as [CommitmentScope; 0]);
    assert_eq!(later, [objects(&[&later_ids[1]])]);
    assert!(later_ids.iter().all(|id| !earlier_ids.contains(id)));
    assert_eq!(
        co_sign(2).unwrap_err(),
        Error::CommitmentObjectOutOfRange {
            position: 2,
            objects: 2
        }
    );
}

#[test]
fn a_countersignature_has_one_object() {
    let first = enveloping(1, &Options::default()).unwrap();
    let countersign = |position| {
        let pending = Document::open(&first)?.countersign(
            &[rades::cades::SignerPath::signer(0)],
            xades::CountersignatureForm::Enveloped,
            &common::certificate("signer-ecdsa"),
            ECDSA_SHA384,
            time(3600),
            &Options::default().commitment_type_for_objects(origin(), [position]),
        )?;
        let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
        pending.complete(&[value])
    };
    assert!(countersign(0).is_ok());
    assert_eq!(
        countersign(1).unwrap_err(),
        Error::CommitmentObjectOutOfRange {
            position: 1,
            objects: 1
        }
    );
}

#[test]
fn the_age_recipe_takes_the_positions_too() {
    let sign = |position| {
        Document::open(DOCUMENT)?
            .sign_age(
                AgePackaging::Enveloped(EnvelopedForm::Alone),
                "text/xml",
                &common::certificate("signer-rsa"),
                RSA_SHA256,
                time(0),
                &AgeOptions::default().commitment_type_for_objects(origin(), [position]),
            )
            .map(finish)
    };
    let (scopes, ids) = scopes(&sign(0).unwrap(), 0);
    assert_eq!(scopes, [objects(&[&ids[0]])]);
    assert!(sign(1).is_err());
}
