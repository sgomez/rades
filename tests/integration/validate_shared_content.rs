//! Signatures and time stamps over one content: each is judged as if it were alone.

use crate::cades_validate::{NOW, findings, kinds, oid, unsupported};
use crate::common;

use common::cms::{
    attribute, children, content_info, signed_data, signer_infos, tlv, with_signer_infos,
};
use common::legacy::{Hash, Scheme, identifier, resign, sign, sign_without_attributes};
use common::token::{IMPRINT, Token};
use common::zip::{Item, asic_s};
use rades::asic::Container;
use rades::cades;
use rades::validation::{Context, FileReport, FindingKind, Material, SignedObject};

const CONTENT: &[u8] = b"the signed content";
const CONTENT_TIME_STAMP: &str = "1.2.840.113549.1.9.16.2.20";
const ED25519: &str = "1.3.101.112";
const STAMPED_AT: u64 = NOW.as_secs() - 1;

fn token(hash: Hash, data: &[u8]) -> Vec<u8> {
    let mut token = Token::over(data, STAMPED_AT);
    let imprint = [identifier(hash.oid()), tlv(0x04, &hash.digest(data))];
    token.info[IMPRINT] = tlv(0x30, &imprint.concat());
    token.sign()
}

/// With content time stamps over what is signed and over something else.
fn content_stamped() -> Vec<u8> {
    let signature = sign("signer-rsa", Scheme::Pkcs1, Hash::Sha256, CONTENT);
    resign(&signature, "signer-rsa", Scheme::Pkcs1, Hash::Sha256, |attributes| {
        let tokens = [
            (Hash::Sha512, CONTENT),
            (Hash::Sha256, b"other"),
            (Hash::Sha256, CONTENT),
        ];
        for (hash, data) in tokens {
            let stamp = attribute(&oid(CONTENT_TIME_STAMP), &token(hash, data));
            attributes.push(stamp);
        }
    })
}

/// Correct and altered signatures, with and without signed attributes, that share hash functions
/// or not.
fn signatures() -> Vec<Vec<u8>> {
    let (rsa, ecdsa) = ("signer-rsa", "signer-ecdsa");
    let mut signatures = vec![content_stamped()];
    for content in [CONTENT, b"other", CONTENT] {
        signatures.extend([
            sign(rsa, Scheme::Pkcs1, Hash::Sha256, content),
            sign(rsa, Scheme::Pss, Hash::Sha512, content),
            sign(ecdsa, Scheme::Ecdsa, Hash::Sha3_256, content),
            sign_without_attributes(rsa, Scheme::Pkcs1, Hash::Sha224, content),
            sign_without_attributes(rsa, Scheme::Pss, Hash::Sha3_512, content),
            sign_without_attributes(ecdsa, Scheme::Ecdsa, Hash::Sha256, content),
        ]);
    }
    signatures
}

/// The report of each signature file of an ASiC-S over [`CONTENT`].
fn reports(files: &[(String, Vec<u8>)]) -> Vec<FileReport> {
    let mut zip = asic_s("content.txt", CONTENT, None);
    let items = files.iter().map(|(name, bytes)| Item::deflated(name, bytes));
    zip.items.extend(items);
    let container = Container::open(&zip.bytes()).unwrap();
    let report = container.validate(&Context::new(NOW)).unwrap();
    report.files().iter().map(|f| f.report().clone()).collect()
}

fn is_altered(kinds: &[FindingKind]) -> bool {
    let object = SignedObject::Content;
    kinds.contains(&FindingKind::HashFailure { object })
        || kinds.contains(&FindingKind::SigCryptoFailure)
}

#[test]
fn each_file_of_a_container_has_the_report_it_has_alone() {
    let signatures = signatures().into_iter().enumerate();
    let mut files: Vec<_> = signatures
        .map(|(n, bytes)| (format!("META-INF/signature{n}.p7s"), bytes))
        .collect();
    let tokens = [
        (Hash::Sha1, CONTENT),
        (Hash::Sha256, b"other"),
        (Hash::Sha256, CONTENT),
        (Hash::Sha384, CONTENT),
    ];
    let tokens = tokens.into_iter().enumerate();
    files.extend(tokens.map(|(n, (hash, data))| {
        (format!("META-INF/timestamp{n}.tst"), token(hash, data))
    }));
    let alone: Vec<_> = files.iter().flat_map(|f| reports(std::slice::from_ref(f))).collect();
    assert_eq!(reports(&files), alone);
    let altered = alone.iter().filter(|report| match report {
        FileReport::Cades(report) => is_altered(&kinds(&report.signatures()[0])),
        FileReport::TimeStamp(report) => {
            let kinds: Vec<_> = report.findings().iter().map(|f| f.kind().clone()).collect();
            is_altered(&kinds)
        }
        _ => panic!("{report:?}"),
    });
    assert_eq!((alone.len(), altered.count()), (23, 7));
}

#[test]
fn each_signer_of_a_signature_has_the_report_it_has_alone() {
    let signatures = signatures();
    let mut certificates: Vec<_> = ["signer-rsa", "signer-ecdsa"]
        .map(common::certificate_der)
        .into();
    certificates.sort();
    let infos: Vec<_> = signatures.iter().flat_map(|s| signer_infos(s)).collect();
    let mut fields = signed_data(&with_signer_infos(&signatures[0], &infos));
    fields[3] = tlv(0xa0, &certificates.concat());
    let detached = children(&fields[2])[0].clone();
    fields[2] = tlv(0x30, &detached);

    let context = Context::new(NOW).detached_content(CONTENT);
    let together = cades::decode(&content_info(&fields)).unwrap();
    let report = together.validate(&context);
    let alone = infos.iter().map(|info| {
        *fields.last_mut().unwrap() = tlv(0x31, info);
        let report = cades::decode(&content_info(&fields)).unwrap().validate(&context);
        report.signatures()[0].clone()
    });
    let alone: Vec<_> = alone.collect();
    assert_eq!(report.signatures(), alone);
    let altered = alone.iter().filter(|report| is_altered(&kinds(report)));
    assert_eq!((alone.len(), altered.count()), (19, 6));
}

/// It would hash the whole content for each signer, which nothing could share.
#[test]
fn ed25519_is_not_verified_over_the_content_of_a_cms() {
    let signature = sign_without_attributes("signer-rsa", Scheme::Pkcs1, Hash::Sha256, CONTENT);
    let certificate = common::certificate_der("signer-ed25519");
    let tbs = children(&children(&certificate)[0]);
    let mut info = children(&signer_infos(&signature)[0]);
    info[1] = tlv(0x30, &[tbs[3].clone(), tbs[1].clone()].concat());
    info[3] = tlv(0x30, &oid(ED25519));
    info[4] = tlv(0x04, &[0; 64]);
    let mut fields = signed_data(&signature);
    fields[3] = tlv(0xa0, &certificate);
    *fields.last_mut().unwrap() = tlv(0x31, &tlv(0x30, &info.concat()));
    let found = findings(&content_info(&fields));
    assert!(found.contains(&unsupported(Material::SignatureValue, ED25519)), "{found:?}");
    assert!(!found.contains(&FindingKind::SigCryptoFailure), "{found:?}");
}
