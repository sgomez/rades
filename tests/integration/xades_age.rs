//! The AGE 1.9 recipe: v1 properties under the AGE policy, outside baseline.

use crate::common;

use common::FixedRng;
use common::tsa::token;
use rades::cades::SignerPath;
use rades::xades::{
    AgeOptions, AgePackaging, Canonicalization, CountersignatureForm, Document, EnvelopedForm,
    IssuerSerial, Options, PendingSignature, SigningCertificate,
};
use rades::{
    CommitmentType, CommitmentTypeIndication, DigestAlgorithm, Error, ExplicitPolicy,
    SignatureAlgorithm, SignaturePolicy, SignerAttributesV2, SignerLocation, SigningTime,
};

/// 2026-10-21T12:00:00Z, within the test signers' validity.
const SIGNING_TIME: u64 = 1_792_584_000;
const RSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15(DigestAlgorithm::Sha256);
const ECDSA_SHA256: SignatureAlgorithm = SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha256);
/// The issuer of `tests/pki/signer-rsa.crt`, as `openssl x509 -issuer -nameopt RFC2253` prints it.
const ISSUER: &str = "CN=rades test intermediate CA,O=rades test";
/// Its serial number, `0x779922863F04F8E99E441CD1EA6F2A549D7C7C43`, in decimal.
const SERIAL: &str = "682784923242738117447147561005795245861048712259";

fn time(offset: u64) -> SigningTime {
    SigningTime::from_unix_seconds(SIGNING_TIME + offset).unwrap()
}

fn document() -> Document {
    Document::open(&common::read("xades/document.xml")).unwrap()
}

fn pending(
    document: &Document,
    packaging: AgePackaging<'_>,
    options: &AgeOptions,
) -> Result<PendingSignature, Error> {
    document.sign_age(
        packaging,
        "text/xml",
        &common::certificate("signer-rsa"),
        RSA_SHA256,
        time(0),
        options,
    )
}

fn complete_rsa(pending: PendingSignature) -> Vec<u8> {
    let value = common::sign_rsa_pkcs1("signer-rsa", &pending.data_to_sign()[0]);
    pending.complete(&[value]).unwrap()
}

fn sign(packaging: AgePackaging<'_>, options: &AgeOptions) -> String {
    let signed = complete_rsa(pending(&document(), packaging, options).unwrap());
    String::from_utf8(signed).unwrap()
}

fn alone(options: &AgeOptions) -> String {
    sign(AgePackaging::Enveloped(EnvelopedForm::Alone), options)
}

fn open() -> Vec<u8> {
    sign(
        AgePackaging::Enveloped(EnvelopedForm::Open),
        &AgeOptions::default(),
    )
    .into_bytes()
}

fn only_signature(xml: &[u8]) -> rades::xades::Signature {
    let document = Document::open(xml).unwrap();
    let [signature] = document.signatures() else {
        panic!("one signature expected");
    };
    signature.clone()
}

fn is_v1(signature: &rades::xades::Signature) -> bool {
    matches!(
        signature.signing_certificate(),
        Some(SigningCertificate::V1(_))
    )
}

fn location() -> SignerLocation {
    SignerLocation::new().country("ES").locality("Testville")
}

#[test]
fn the_signing_certificate_is_v1_with_an_rfc_4514_issuer_and_a_decimal_serial() {
    let xml = alone(&AgeOptions::default());
    assert!(
        xml.contains(&format!(
            "<xades:SigningCertificate><xades:Cert><xades:CertDigest><ds:DigestMethod \
             Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>\
             <ds:DigestValue>{}</ds:DigestValue></xades:CertDigest><xades:IssuerSerial>\
             <ds:X509IssuerName>{ISSUER}</ds:X509IssuerName><ds:X509SerialNumber>{SERIAL}\
             </ds:X509SerialNumber></xades:IssuerSerial></xades:Cert></xades:SigningCertificate>",
            base64(&sha256(&common::certificate_der("signer-rsa")))
        )),
        "{xml}"
    );
    assert!(!xml.contains("SigningCertificateV2"));
    let signature = only_signature(xml.as_bytes());
    let Some(SigningCertificate::V1(certificates)) = signature.signing_certificate() else {
        panic!("a v1 signing certificate expected");
    };
    assert_eq!(
        certificates[0].issuer_serial(),
        Some(&IssuerSerial::Text {
            issuer: ISSUER.to_owned(),
            serial: SERIAL.to_owned(),
        })
    );
}

#[test]
fn the_policy_is_always_age_1_9() {
    let xml = alone(&AgeOptions::default());
    assert_eq!(
        only_signature(xml.as_bytes()).signature_policy(),
        Some(&SignaturePolicy::Explicit(ExplicitPolicy::age_v1_9()))
    );
    let certificate = xml.find("</xades:SigningCertificate>").unwrap();
    let policy = xml.find("<xades:SignaturePolicyIdentifier>").unwrap();
    assert!(certificate < policy);
}

#[test]
fn the_document_has_its_data_object_format() {
    let xml = alone(&AgeOptions::default());
    assert!(xml.contains("<xades:DataObjectFormat ObjectReference=\"#r-"));
    assert!(xml.contains("<xades:MimeType>text/xml</xades:MimeType>"));
}

#[test]
fn place_and_roles_are_written_in_v1_form_when_given() {
    let none = alone(&AgeOptions::default());
    assert!(!none.contains("SignatureProductionPlace"));
    assert!(!none.contains("SignerRole"));
    let options = AgeOptions::default()
        .production_place(location())
        .signer_attributes(SignerAttributesV2::claimed_roles(["emisor"]));
    let xml = alone(&options);
    assert!(
        xml.contains(
            "</xades:SignaturePolicyIdentifier><xades:SignatureProductionPlace>\
             <xades:City>Testville</xades:City><xades:CountryName>ES</xades:CountryName>\
             </xades:SignatureProductionPlace><xades:SignerRole><xades:ClaimedRoles>\
             <xades:ClaimedRole>emisor</xades:ClaimedRole></xades:ClaimedRoles>\
             </xades:SignerRole></xades:SignedSignatureProperties>"
        ),
        "{xml}"
    );
    assert!(!xml.contains("V2>"));
    let signature = only_signature(xml.as_bytes());
    assert_eq!(signature.signer_location(), Some(&location()));
    assert_eq!(
        signature.signer_attributes(),
        Some(&SignerAttributesV2::claimed_roles(["emisor"]))
    );
}

#[test]
fn a_postal_address_is_refused_since_v1_has_no_street() {
    let options =
        AgeOptions::default().production_place(location().postal_address(["1 Test Street"]));
    assert_eq!(
        pending(
            &document(),
            AgePackaging::Enveloped(EnvelopedForm::Alone),
            &options
        )
        .unwrap_err(),
        Error::AgePostalAddress
    );
}

#[test]
fn enveloping_and_externally_detached_are_refused_never_switched() {
    for packaging in [AgePackaging::Enveloping, AgePackaging::Detached] {
        assert_eq!(
            pending(&document(), packaging, &AgeOptions::default()).unwrap_err(),
            Error::AgePackaging
        );
        assert_eq!(
            Document::open(&open())
                .unwrap()
                .co_sign_age(
                    packaging,
                    "text/xml",
                    &common::certificate("signer-rsa"),
                    RSA_SHA256,
                    time(3600),
                    &AgeOptions::default(),
                )
                .unwrap_err(),
            Error::AgePackaging
        );
    }
}

#[test]
fn the_enveloped_forms_are_those_of_baseline() {
    let alone = alone(&AgeOptions::default());
    assert!(alone.contains(
        "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\">"
    ));
    let open = String::from_utf8(open()).unwrap();
    assert!(open.contains("Filter=\"subtract\">/descendant::ds:Signature<"));
}

#[test]
fn an_element_is_signed_internally_detached() {
    let internal = Document::open(&common::read("xades/internal.xml")).unwrap();
    let signed = complete_rsa(
        pending(
            &internal,
            AgePackaging::InternallyDetached("header"),
            &AgeOptions::default().insertion_point("section"),
        )
        .unwrap(),
    );
    let signature = only_signature(&signed);
    assert_eq!(signature.references()[0].uri(), Some("#header"));
    assert!(is_v1(&signature));
    let xml = String::from_utf8(signed).unwrap();
    let at = xml.find("<ds:Signature").unwrap();
    assert!(at > xml.find("<section").unwrap() && at < xml.find("</section>").unwrap());
}

#[test]
fn canonicalizations_key_info_and_commitments_are_those_of_baseline() {
    let options = AgeOptions::default()
        .signature_canonicalization(Canonicalization::Inclusive10)
        .content_canonicalization(Canonicalization::Exclusive)
        .sign_key_info(true)
        .commitment_type(CommitmentTypeIndication::new(CommitmentType::ProofOfOrigin));
    let xml = alone(&options);
    assert!(xml.contains(
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\">"
    ));
    assert!(xml.contains("<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\">"));
    assert!(xml.contains("<ds:KeyInfo Id=\"key-"));
    assert!(xml.contains(
        "<xades:Identifier>http://uri.etsi.org/01903/v1.2.2#ProofOfOrigin</xades:Identifier>"
    ));
    let default = alone(&AgeOptions::default());
    assert!(default.contains(
        "<ds:Transform Algorithm=\"http://www.w3.org/2006/12/xml-c14n11\"></ds:Transform>"
    ));
}

#[test]
fn a_content_time_stamp_is_added_as_in_baseline() {
    let pending = pending(
        &document(),
        AgePackaging::Enveloped(EnvelopedForm::Alone),
        &AgeOptions::default(),
    )
    .unwrap();
    let request = pending
        .content_time_stamp_request(DigestAlgorithm::Sha256, None, &mut FixedRng(0x91))
        .unwrap();
    let stamped = pending
        .content_time_stamp(&token("bt-xades-ct-age", &request))
        .unwrap();
    let xml = String::from_utf8(complete_rsa(stamped)).unwrap();
    assert!(xml.contains("<xades:AllDataObjectsTimeStamp"));
    assert!(xml.contains("<xades:SigningCertificate>"));
}

#[test]
fn a_recipe_signature_is_co_signed_by_baseline_and_under_the_recipe() {
    let baseline = Document::open(&open())
        .unwrap()
        .co_sign_enveloped(
            EnvelopedForm::Open,
            "text/xml",
            &common::certificate("signer-ecdsa"),
            ECDSA_SHA256,
            time(3600),
            &Options::default(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &baseline.data_to_sign()[0]);
    let both = Document::open(&baseline.complete(&[value]).unwrap()).unwrap();
    let [first, second] = both.signatures() else {
        panic!("two signatures expected");
    };
    assert!(is_v1(first));
    assert!(matches!(
        second.signing_certificate(),
        Some(SigningCertificate::V2(_))
    ));
    let recipe = Document::open(&open())
        .unwrap()
        .co_sign_age(
            AgePackaging::Enveloped(EnvelopedForm::Open),
            "text/xml",
            &common::certificate("signer-ecdsa"),
            ECDSA_SHA256,
            time(3600),
            &AgeOptions::default(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &recipe.data_to_sign()[0]);
    let both = Document::open(&recipe.complete(&[value]).unwrap()).unwrap();
    assert!(both.signatures().iter().all(is_v1));
}

fn countersign_age(xml: &[u8]) -> Document {
    let pending = Document::open(xml)
        .unwrap()
        .countersign_age(
            &[SignerPath::signer(0)],
            CountersignatureForm::Enveloped,
            &common::certificate("signer-ecdsa"),
            ECDSA_SHA256,
            time(3 * 3600),
            &AgeOptions::default(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    Document::open(&pending.complete(&[value]).unwrap()).unwrap()
}

#[test]
fn a_baseline_signature_is_countersigned_under_the_recipe() {
    let baseline = common::read("xades/enveloped-open.xml");
    let document = countersign_age(&baseline);
    let signature = &document.signatures()[0];
    assert!(!is_v1(signature));
    let countersignature = &signature.countersignatures()[0];
    assert!(is_v1(countersignature));
    assert_eq!(
        countersignature.signature_policy(),
        Some(&SignaturePolicy::Explicit(ExplicitPolicy::age_v1_9()))
    );
    let xml = countersignature
        .properties()
        .iter()
        .map(rades::xades::Property::xml)
        .collect::<String>();
    assert!(
        xml.contains("<xades:MimeType>text/xml</xades:MimeType>"),
        "{xml}"
    );
}

#[test]
fn a_recipe_signature_is_countersigned_by_baseline() {
    let pending = Document::open(&open())
        .unwrap()
        .countersign(
            &[SignerPath::signer(0)],
            CountersignatureForm::Enveloped,
            &common::certificate("signer-ecdsa"),
            ECDSA_SHA256,
            time(3 * 3600),
            &Options::default(),
        )
        .unwrap();
    let value = common::sign_ecdsa("signer-ecdsa", &pending.data_to_sign()[0]);
    let document = Document::open(&pending.complete(&[value]).unwrap()).unwrap();
    let signature = &document.signatures()[0];
    assert!(is_v1(signature));
    assert!(matches!(
        signature.countersignatures()[0].signing_certificate(),
        Some(SigningCertificate::V2(_))
    ));
}

#[test]
fn a_recipe_signature_is_time_stamped_as_in_baseline() {
    let stamped = common::tsa::stamp_xml(
        &open(),
        &SignerPath::signer(0),
        Canonicalization::Exclusive,
        DigestAlgorithm::Sha256,
        "bt-xades-age",
    );
    let xml = String::from_utf8(stamped).unwrap();
    assert!(xml.contains("<xades:SignatureTimeStamp"));
    assert!(is_v1(&only_signature(xml.as_bytes())));
}

#[test]
fn baseline_keeps_signing_under_age_1_9_with_v2_properties() {
    let pending = document()
        .sign_enveloped(
            EnvelopedForm::Alone,
            "text/xml",
            &common::certificate("signer-rsa"),
            RSA_SHA256,
            time(0),
            &Options::default().signature_policy(ExplicitPolicy::age_v1_9()),
        )
        .unwrap();
    let signature = only_signature(&complete_rsa(pending));
    assert!(matches!(
        signature.signing_certificate(),
        Some(SigningCertificate::V2(_))
    ));
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).to_vec()
}

fn base64(bytes: &[u8]) -> String {
    use base64ct::Encoding as _;
    base64ct::Base64::encode_string(bytes)
}
