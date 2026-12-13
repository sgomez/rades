///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS eu.europa.ec.joinup.sd-dss:dss-cades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-validation:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-policy-jaxb:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-token:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-crl-parser-stream:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-cms-object:6.5.1
//DEPS org.slf4j:slf4j-nop:2.0.17

import eu.europa.esig.dss.cades.CAdESSignatureParameters;
import eu.europa.esig.dss.cades.signature.CAdESCounterSignatureParameters;
import eu.europa.esig.dss.cades.signature.CAdESService;
import eu.europa.esig.dss.enumerations.CommitmentTypeEnum;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.TimestampType;
import eu.europa.esig.dss.spi.x509.tsp.TimestampToken;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.Policy;
import eu.europa.esig.dss.model.SignerLocation;
import eu.europa.esig.dss.model.SignaturePolicyStore;
import eu.europa.esig.dss.model.SpDocSpecification;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.UserNotice;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.Pkcs12SignatureToken;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore.PasswordProtection;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Consumer;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.util.encoders.Hex;

/** Signs the cases of `tests/dss_cades_bb.rs` with DSS and fails on any field that differs from rades' and is not expected to. */
public class Compare {
    private static final long SIGNING_TIME = 1_792_584_000L;
    private static final long YEAR_2050 = 2_524_608_000L;
    private static final String POLICY_OID = "1.2.3.4.5.6";
    private static final String POLICY_URL = "http://example.org/policy";

    /** Field, of any signer, to the reason rades and DSS may differ in it. */
    private static final Map<String, String> EXPECTED = Map.of(
            "signedAttrs 1.2.840.113549.1.9.52", "rades adds cms-algorithm-protection (RFC 6211)");

    /** The options of a case that countersigns the signer of its content; DSS cannot countersign a countersignature. */
    private static final Consumer<CAdESSignatureParameters> COUNTERSIGN = p -> {};

    private record Case(String name, byte[] content, boolean detached, SignatureAlgorithm algorithm,
            Consumer<CAdESSignatureParameters> options, SignaturePolicyStore store) {
        Case(String name, byte[] content, boolean detached, SignatureAlgorithm algorithm,
                Consumer<CAdESSignatureParameters> options) {
            this(name, content, detached, algorithm, options, null);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 2 && args.length != 3) {
            System.err.println("usage: Compare <test PKI directory> <rades signatures> [directory for DSS' signatures]");
            System.exit(2);
        }
        Path pki = Path.of(args[0]);
        Path rades = Path.of(args[1]);
        int unexpected = 0;
        List<Case> cases = cases(rades, pki);
        for (Case c : cases) {
            byte[] theirs = sign(pki, c);
            if (args.length == 3) {
                Files.write(Path.of(args[2]).resolve(c.name() + ".p7m"), theirs);
            }
            Map<String, String> dss = fields(theirs);
            byte[] signature = Files.readAllBytes(rades.resolve(c.name() + ".p7m"));
            Map<String, String> ours = fields(signature);
            TreeSet<String> names = new TreeSet<>(dss.keySet());
            names.addAll(ours.keySet());
            int before = unexpected;
            if (!Arrays.equals(signature, ASN1Primitive.fromByteArray(signature).getEncoded(ASN1Encoding.DER))) {
                unexpected++;
                System.out.println("NOT DER  " + c.name());
            }
            for (String field : names) {
                String a = dss.getOrDefault(field, "absent");
                String b = ours.getOrDefault(field, "absent");
                if (!a.equals(b) && !EXPECTED.containsKey(field.split(" @")[0])) {
                    unexpected++;
                    System.out.println("DIFFERS  " + c.name() + ": " + field + "\n  DSS   " + a + "\n  rades " + b);
                }
            }
            String theirsRead = reading(theirs);
            String oursRead = reading(signature);
            if (!theirsRead.equals(oursRead)) {
                unexpected++;
                System.out.println("READS    " + c.name() + ": location and roles\n  DSS   " + theirsRead + "\n  rades " + oursRead);
            }
            if (before == unexpected) {
                System.out.println("ok       " + c.name() + ": " + names.size() + " fields");
            }
        }
        if (unexpected > 0) {
            System.err.println(unexpected + " unexpected differences with DSS");
            System.exit(1);
        }
        System.out.println("rades signs like DSS on " + cases.size() + " cases");
    }

    private static List<Case> cases(Path dir, Path pki) throws Exception {
        TimestampToken stamp = new TimestampToken(
                new TimeStampResponse(Files.readAllBytes(pki.resolve("../tsa/other.tsr"))).getTimeStampToken().getEncoded(),
                TimestampType.CONTENT_TIMESTAMP);
        byte[] hello = Files.readAllBytes(dir.resolve("hello.txt"));
        byte[] inner = Files.readAllBytes(dir.resolve("rsa-sha512.p7m"));
        SignatureAlgorithm rsa = SignatureAlgorithm.RSA_SHA512;
        Consumer<CAdESSignatureParameters> none = p -> {};
        List<Case> cases = new ArrayList<>(List.of(
                new Case("hints", hello, false, rsa, p -> {
                    p.setContentHintsType("1.2.840.113549.1.7.1");
                    p.setContentHintsDescription("text/plain");
                    p.setContentIdentifierPrefix("TEST-PREFIX");
                    p.setContentIdentifierSuffix("-TEST-SUFFIX");
                }),
                new Case("detached", hello, true, rsa, none),
                new Case("detached-empty", new byte[0], true, rsa, none),
                new Case("only-signer", hello, false, rsa, p -> {
                    // `setCertificateChain` adds to the chain already set.
                    p.getCertificateChain().clear();
                    p.setCertificateChain(p.getSigningCertificate());
                }),
                new Case("after-2049", hello, false, rsa, p -> p.bLevel().setSigningDate(new Date(YEAR_2050 * 1000))),
                new Case("nested-attached", inner, false, rsa, p -> p.setParallelSignature(false)),
                new Case("nested-detached", inner, true, rsa, p -> p.setParallelSignature(false)),
                new Case("co-signed-attached", Files.readAllBytes(dir.resolve("rsa-sha512.p7m")), false,
                        SignatureAlgorithm.ECDSA_SHA256, none),
                new Case("co-signed-detached", Files.readAllBytes(dir.resolve("detached.p7m")), true,
                        SignatureAlgorithm.ECDSA_SHA256, p -> p.setDetachedContents(List.of(new InMemoryDocument(hello)))),
                new Case("counter-signed", inner, false, SignatureAlgorithm.ECDSA_SHA256, COUNTERSIGN),
                new Case("signer-attributes", hello, false, rsa, p -> {
                    SignerLocation location = new SignerLocation();
                    location.setCountry("LU");
                    location.setLocality("Kehlen");
                    location.setPostalAddress(List.of("Line1", "Line2"));
                    p.bLevel().setSignerLocation(location);
                    p.bLevel().setClaimedSignerRoles(List.of("supplier"));
                }),
                new Case("content-time-stamp", hello, false, rsa, p -> p.setContentTimestamps(List.of(stamp))),
                new Case("policy-uri", hello, false, rsa,
                        p -> p.bLevel().setSignaturePolicy(policy(DigestAlgorithm.SHA256, 32))),
                new Case("policy-store", hello, false, rsa, p -> p.bLevel().setSignaturePolicy(policyOver(hello)),
                        store(s -> s.setSignaturePolicyContent(new InMemoryDocument(hello)))),
                new Case("policy-store-uri", hello, false, rsa, p -> p.bLevel().setSignaturePolicy(policyOver(hello)),
                        store(s -> s.setSigPolDocLocalURI("file:///policy.txt"))),
                new Case("policy-qualifiers", hello, false, rsa, p -> {
                    Policy policy = policy(DigestAlgorithm.SHA1, 20);
                    UserNotice notice = new UserNotice();
                    notice.setOrganization("rades test");
                    notice.setNoticeNumbers(1, 2, 3, 4);
                    notice.setExplicitText("test notice");
                    policy.setUserNotice(notice);
                    SpDocSpecification specification = new SpDocSpecification();
                    specification.setId(POLICY_OID);
                    policy.setSpDocSpecification(specification);
                    p.bLevel().setSignaturePolicy(policy);
                })));
        Map<String, CommitmentTypeEnum> commitments = Map.of(
                "origin", CommitmentTypeEnum.ProofOfOrigin, "receipt", CommitmentTypeEnum.ProofOfReceipt,
                "delivery", CommitmentTypeEnum.ProofOfDelivery, "sender", CommitmentTypeEnum.ProofOfSender,
                "approval", CommitmentTypeEnum.ProofOfApproval, "creation", CommitmentTypeEnum.ProofOfCreation);
        for (String name : new TreeSet<>(commitments.keySet())) {
            cases.add(new Case("commitment-" + name, hello, false, rsa,
                    p -> p.bLevel().setCommitmentTypeIndications(List.of(commitments.get(name)))));
        }
        Map<String, EncryptionAlgorithm> schemes = Map.of(
                "rsa", EncryptionAlgorithm.RSA, "pss", EncryptionAlgorithm.RSASSA_PSS, "ecdsa", EncryptionAlgorithm.ECDSA);
        for (String scheme : new TreeSet<>(schemes.keySet())) {
            for (String digest : List.of("sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512")) {
                DigestAlgorithm algorithm = DigestAlgorithm.valueOf(digest.toUpperCase().replace('-', '_'));
                cases.add(new Case(scheme + "-" + digest, hello, false,
                        SignatureAlgorithm.getAlgorithm(schemes.get(scheme), algorithm), none));
            }
        }
        return cases;
    }

    private static Policy policy(DigestAlgorithm algorithm, int length) {
        Policy policy = new Policy();
        policy.setId(POLICY_OID);
        policy.setDigestAlgorithm(algorithm);
        byte[] hash = new byte[length];
        Arrays.fill(hash, (byte) 0x5a);
        policy.setDigestValue(hash);
        policy.setSpuri(POLICY_URL);
        return policy;
    }

    private static Policy policyOver(byte[] document) {
        Policy policy = policy(DigestAlgorithm.SHA256, 32);
        policy.setDigestValue(DSSUtils.digest(DigestAlgorithm.SHA256, document));
        return policy;
    }

    private static SignaturePolicyStore store(Consumer<SignaturePolicyStore> document) {
        SignaturePolicyStore store = new SignaturePolicyStore();
        SpDocSpecification specification = new SpDocSpecification();
        specification.setId(POLICY_OID);
        store.setSpDocSpecification(specification);
        document.accept(store);
        return store;
    }

    private static byte[] sign(Path pki, Case c) throws Exception {
        boolean ec = c.algorithm().getEncryptionAlgorithm() == EncryptionAlgorithm.ECDSA;
        Path store = pki.resolve(ec ? "signer-ecdsa.p12" : "signer-rsa.p12");
        try (Pkcs12SignatureToken token =
                new Pkcs12SignatureToken(store.toFile(), new PasswordProtection("rades".toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            CertificateToken intermediate = DSSUtils.loadCertificate(pki.resolve("intermediate.crt").toFile());
            CAdESSignatureParameters parameters = c.options() == COUNTERSIGN
                    ? new CAdESCounterSignatureParameters()
                    : new CAdESSignatureParameters();
            parameters.setSignatureLevel(SignatureLevel.CAdES_BASELINE_B);
            parameters.setSignaturePackaging(c.detached() ? SignaturePackaging.DETACHED : SignaturePackaging.ENVELOPING);
            parameters.setSigningCertificate(key.getCertificate());
            parameters.setCertificateChain(key.getCertificate(), intermediate);
            parameters.setDigestAlgorithm(c.algorithm().getDigestAlgorithm());
            parameters.setEncryptionAlgorithm(c.algorithm().getEncryptionAlgorithm());
            parameters.bLevel().setSigningDate(new Date(SIGNING_TIME * 1000));
            c.options().accept(parameters);
            CAdESService service = new CAdESService(new CommonCertificateVerifier());
            DSSDocument document = new InMemoryDocument(c.content());
            if (parameters instanceof CAdESCounterSignatureParameters counter) {
                counter.setSignatureIdToCounterSign(
                        SignedDocumentValidator.fromDocument(document).getSignatures().get(0).getId());
                ToBeSigned data = service.getDataToBeCounterSigned(document, counter);
                return DSSUtils.toByteArray(
                        service.counterSignSignature(document, counter, token.sign(data, c.algorithm(), key)));
            }
            ToBeSigned data = service.getDataToSign(document, parameters);
            DSSDocument signed = service.signDocument(document, parameters, token.sign(data, c.algorithm(), key));
            if (c.store() != null) {
                signed = service.addSignaturePolicyStore(signed, c.store());
            }
            return DSSUtils.toByteArray(signed);
        }
    }

    /** The signer location and the claimed roles DSS reads from each signature. */
    private static String reading(byte[] cms) {
        SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(new InMemoryDocument(cms));
        validator.setCertificateVerifier(new CommonCertificateVerifier());
        DiagnosticData data = validator.validateDocument().getDiagnosticData();
        return data.getSignatures().stream().map(Compare::reading).sorted().toList().toString();
    }

    private static String reading(SignatureWrapper signature) {
        String location = signature.getCountryName() + "|" + signature.getCity() + "|" + signature.getStreetAddress();
        List<String> roles = signature.getClaimedRoles().stream().map(role -> role.getRole()).toList();
        return location + " roles=" + roles;
    }

    /** Every field of the signature but the value itself, which covers the attributes that differ. */
    private static Map<String, String> fields(byte[] cms) throws Exception {
        Map<String, String> fields = new TreeMap<>();
        ContentInfo info = ContentInfo.getInstance(cms);
        SignedData data = SignedData.getInstance(info.getContent());
        fields.put("contentType", info.getContentType().getId());
        fields.put("version", data.getVersion().toString());
        fields.put("digestAlgorithms", hex(data.getDigestAlgorithms()));
        fields.put("eContentType", data.getEncapContentInfo().getContentType().getId());
        put(fields, "eContent", data.getEncapContentInfo().getContent());
        members(fields, "certificate", data.getCertificates());
        members(fields, "crl", data.getCRLs());
        fields.put("signerInfos", String.valueOf(data.getSignerInfos().size()));
        for (ASN1Encodable element : data.getSignerInfos()) {
            signer(fields, SignerInfo.getInstance(element), "");
        }
        return fields;
    }

    /** The fields of one signer, each ending in `@` and the serial number of its certificate, then the signer it covers. */
    private static void signer(Map<String, String> fields, SignerInfo signer, String covered) throws Exception {
        String of = " @" + IssuerAndSerialNumber.getInstance(signer.getSID().getId()).getSerialNumber() + covered;
        fields.put("signer version" + of, signer.getVersion().toString());
        fields.put("signer sid" + of, hex(signer.getSID()));
        fields.put("signer digestAlgorithm" + of, hex(signer.getDigestAlgorithm()));
        fields.put("signer signatureAlgorithm" + of, hex(signer.getDigestEncryptionAlgorithm()));
        for (ASN1Encodable element : signer.getAuthenticatedAttributes()) {
            Attribute attribute = Attribute.getInstance(element);
            String previous = fields.put("signedAttrs " + attribute.getAttrType().getId() + of, hex(attribute.getAttrValues()));
            if (previous != null) {
                throw new IllegalStateException("repeated attribute " + attribute.getAttrType());
            }
        }
        if (signer.getUnauthenticatedAttributes() == null) {
            return;
        }
        for (ASN1Encodable element : signer.getUnauthenticatedAttributes()) {
            Attribute attribute = Attribute.getInstance(element);
            if (attribute.getAttrType().equals(CMSAttributes.counterSignature)) {
                for (ASN1Encodable value : attribute.getAttrValues()) {
                    signer(fields, SignerInfo.getInstance(value), of);
                }
            } else {
                fields.put("unsignedAttrs " + attribute.getAttrType().getId() + of, hex(attribute.getAttrValues()));
            }
        }
    }

    private static void members(Map<String, String> fields, String name, ASN1Set set) throws Exception {
        if (set != null) {
            for (ASN1Encodable element : set) {
                fields.put(name + " " + Hex.toHexString(DSSUtils.digest(DigestAlgorithm.SHA256,
                        element.toASN1Primitive().getEncoded(ASN1Encoding.DER))), "present");
            }
        }
    }

    private static void put(Map<String, String> fields, String name, ASN1Encodable value) throws Exception {
        if (value != null) {
            fields.put(name, hex(value));
        }
    }

    private static String hex(ASN1Encodable value) throws Exception {
        return Hex.toHexString(value.toASN1Primitive().getEncoded(ASN1Encoding.DER));
    }
}
