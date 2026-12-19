///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS eu.europa.ec.joinup.sd-dss:dss-xades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-validation:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-token:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons:6.5.1
//DEPS org.slf4j:slf4j-nop:2.0.17
//SOURCES XadesCase.java
//SOURCES XadesCommitments.java
//SOURCES XadesContentStamps.java
//SOURCES XadesCountersigns.java
//SOURCES XadesDifferences.java
//SOURCES XadesExtension.java
//SOURCES XadesFacturae.java
//SOURCES XadesFields.java
//SOURCES XadesIndividualStamps.java
//SOURCES XadesPolicyStores.java

import eu.europa.esig.dss.enumerations.CommitmentType;
import eu.europa.esig.dss.enumerations.CommitmentTypeEnum;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.MimeType;
import eu.europa.esig.dss.enumerations.MimeTypeEnum;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.DigestDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.SignerLocation;
import eu.europa.esig.dss.model.Policy;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.Pkcs12SignatureToken;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.reference.CanonicalizationTransform;
import eu.europa.esig.dss.xades.reference.DSSReference;
import eu.europa.esig.dss.xades.reference.DSSTransform;
import eu.europa.esig.dss.xades.reference.EnvelopedSignatureTransform;
import eu.europa.esig.dss.xades.reference.XPath2FilterEnvelopedSignatureTransform;
import eu.europa.esig.dss.xades.signature.XAdESCounterSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESService;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore.PasswordProtection;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Signs the cases of `tests/integration/dss_xades_bb.rs` with DSS, and extends those of `tests/integration/dss_xades_bt.rs` to B-T with the same
 * tokens, adds the policy stores of `tests/integration/dss_xades_policy_store.rs`, and fails on any field that differs from rades' and is not expected to.
 */
public class CompareXades {
    private static final long SIGNING_TIME = 1_792_584_000L;
    static final String EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#";
    static final String C14N10 = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
    static final String C14N11 = "http://www.w3.org/2006/12/xml-c14n11";

    private static Path tsa;

    private static Policy policy(String id, String spuri, String sha1) {
        Policy policy = new Policy();
        policy.setId(id);
        policy.setSpuri(spuri);
        policy.setDigestAlgorithm(DigestAlgorithm.SHA1);
        policy.setDigestValue(java.util.Base64.getDecoder().decode(sha1));
        return policy;
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 2 && args.length != 3) {
            System.err.println("usage: CompareXades <test PKI directory> <rades signatures> [directory for DSS' signatures]");
            System.exit(2);
        }
        Path pki = Path.of(args[0]);
        Path rades = Path.of(args[1]);
        int unexpected = 0;
        List<Case> cases = cases(rades);
        tsa = rades.resolveSibling("tsa");
        Map<String, byte[]> signed = new java.util.LinkedHashMap<>();
        for (Case c : cases) {
            signed.put(c.name(), sign(pki, c));
        }
        for (XadesExtension e : XadesExtension.CASES) {
            signed.put(e.name(), e.extend(rades.getParent()));
        }
        for (XadesPolicyStores s : XadesPolicyStores.CASES) {
            signed.put(s.name(), s.add(rades.getParent()));
        }
        for (Map.Entry<String, byte[]> theirs : signed.entrySet()) {
            if (args.length == 3) {
                Files.write(Path.of(args[2]).resolve(theirs.getKey() + ".xml"), theirs.getValue());
            }
            unexpected += XadesFields.compare(theirs.getKey(), theirs.getValue(),
                    Files.readAllBytes(rades.resolve(theirs.getKey() + ".xml")), XadesCountersigns.expected(XadesDifferences.EXPECTED));
        }
        if (unexpected > 0) {
            System.err.println(unexpected + " unexpected differences with DSS");
            System.exit(1);
        }
        System.out.println("rades signs like DSS on " + signed.size() + " XAdES cases");
    }

    private static List<Case> cases(Path dir) throws Exception {
        SignatureAlgorithm rsa = SignatureAlgorithm.RSA_SHA256;
        byte[] hello = Files.readAllBytes(dir.resolve("hello.txt"));
        byte[] binary = new byte[256];
        for (int i = 0; i < binary.length; i++) {
            binary[i] = (byte) i;
        }
        byte[] data = Files.readAllBytes(dir.resolve("data.bin"));
        Doc text = new Doc("hello.txt", hello, MimeTypeEnum.TEXT, false);
        Doc bin = new Doc("data.bin", data, MimeTypeEnum.BINARY, false);
        List<Case> cases = new ArrayList<>(List.of(
                new Case("detached-bytes", SignaturePackaging.DETACHED, List.of(text), rsa, EXCLUSIVE),
                new Case("detached-digest", SignaturePackaging.DETACHED,
                        List.of(new Doc("hello.txt", hello, MimeTypeEnum.TEXT, true)), rsa, EXCLUSIVE),
                new Case("detached-two", SignaturePackaging.DETACHED, List.of(text, bin), rsa, EXCLUSIVE),
                Case.manifest("manifest-two", List.of(text, bin), rsa, EXCLUSIVE),
                new Case("enveloping-two", SignaturePackaging.ENVELOPING, List.of(text, bin), rsa, EXCLUSIVE),
                new Case("enveloping-place-roles", SignaturePackaging.ENVELOPING,
                        List.of(new Doc("enveloping-place-roles", hello, MimeTypeEnum.TEXT, false)), rsa, EXCLUSIVE, true),
                new Case("enveloping-binary", binary, MimeTypeEnum.BINARY, rsa, EXCLUSIVE),
                new Case("enveloping-c14n10", hello, MimeTypeEnum.TEXT, rsa, C14N10),
                new Case("enveloping-c14n11", hello, MimeTypeEnum.TEXT, rsa, C14N11),
                new Case("detached-keyinfo", SignaturePackaging.DETACHED, List.of(text), rsa, EXCLUSIVE),
                new Case("enveloping-keyinfo", hello, MimeTypeEnum.TEXT, rsa, EXCLUSIVE),
                new Case("enveloping-keyinfo-c14n10", hello, MimeTypeEnum.TEXT, rsa, C14N10),
                new Case("enveloping-commitments", SignaturePackaging.ENVELOPING,
                        List.of(new Doc("enveloping-commitments", hello, MimeTypeEnum.TEXT, false)), rsa, EXCLUSIVE,
                        List.of(CommitmentTypeEnum.ProofOfOrigin, CommitmentTypeEnum.ProofOfReceipt,
                                CommitmentTypeEnum.ProofOfDelivery, CommitmentTypeEnum.ProofOfSender,
                                CommitmentTypeEnum.ProofOfApproval, CommitmentTypeEnum.ProofOfCreation)),
                new Case("enveloping-policy-age", hello, MimeTypeEnum.TEXT, rsa, EXCLUSIVE,
                        policy("urn:oid:2.16.724.1.3.1.1.2.1.9", "https://sede.administracion.gob.es/politica_de_firma_anexo_1.pdf",
                                "G7roucf600+f03r/o0bAOQ6WAs0=")),
                new Case("enveloping-policy-uri", hello, MimeTypeEnum.TEXT, rsa, EXCLUSIVE,
                        policy("http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf",
                                null, "Ohixl6upD6av8N7pEvDABhEL6hM=")),
                new Case("enveloping-commitment-objects", SignaturePackaging.ENVELOPING, List.of(text, bin), rsa, EXCLUSIVE),
                new Case("detached-commitment-objects", SignaturePackaging.DETACHED, List.of(text, bin), rsa, EXCLUSIVE),
                Case.stamped("enveloping-content-time-stamp", List.of(new Doc("enveloping-content-time-stamp", hello,
                        MimeTypeEnum.TEXT, false)), rsa, EXCLUSIVE, "bt-xades-ct-content"),
                Case.stamped("enveloping-two-content-time-stamp", List.of(text, bin), rsa, EXCLUSIVE, "bt-xades-ct-two"),
                new Case("enveloping-individual-time-stamp", SignaturePackaging.ENVELOPING, List.of(text, bin), rsa, EXCLUSIVE),
                new Case("enveloping-individual-all-time-stamps", SignaturePackaging.ENVELOPING, List.of(text, bin), rsa,
                        EXCLUSIVE),
                new Case("detached-individual-time-stamp", SignaturePackaging.DETACHED, List.of(text, bin), rsa, EXCLUSIVE),
                new Case("enveloped-individual-time-stamp", SignaturePackaging.ENVELOPED, List.of(new Doc("document.xml",
                        Files.readAllBytes(dir.resolve("document.xml")), MimeTypeEnum.XML, false)), rsa, EXCLUSIVE, "alone",
                        C14N11)));
        String[][] enveloped = {
            {"enveloped-alone", "document.xml", "alone", C14N11},
            {"enveloped-open", "document.xml", "open", C14N11},
            {"enveloped-content-c14n10", "document.xml", "open", C14N10},
            {"enveloped-content-exclusive", "document.xml", "open", EXCLUSIVE},
            {"enveloped-utf16", "document-utf16.xml", "open", C14N11},
            {"enveloped-latin1", "document-latin1.xml", "alone", C14N11},
            {"enveloped-empty-root", "empty-root.xml", "alone", C14N11},
            {"enveloped-xml-lang", "xml-lang.xml", "open", C14N11},
        };
        for (String[] e : enveloped) {
            byte[] input = Files.readAllBytes(dir.resolve(e[1]));
            if (e[1].contains("utf16")) {
                // DSS does not take UTF-16 as XML; the same document in UTF-8 has the same canonical form.
                input = new String(input, StandardCharsets.UTF_16).replace("encoding=\"UTF-16\"", "encoding=\"UTF-8\"")
                        .getBytes(StandardCharsets.UTF_8);
            }
            cases.add(new Case(e[0], SignaturePackaging.ENVELOPED, List.of(new Doc(e[1], input, MimeTypeEnum.XML, false)),
                    rsa, EXCLUSIVE, e[2], e[3]));
        }
        // DSS co-signs the same first signature, an hour later, as the second signer of tests/integration/dss_xades_co_sign.rs.
        // It refuses to co-sign AutoFirma's, whose enveloped-signature transform it takes for the alone form.
        Object[][] coSigned = {
            {"enveloped-open-cosign", "enveloped-open.xml", "open", C14N11, SignatureAlgorithm.ECDSA_SHA256},
            {"enveloped-open-cosign-alone", "enveloped-open.xml", "alone", EXCLUSIVE, SignatureAlgorithm.ECDSA_SHA256},
        };
        for (Object[] e : coSigned) {
            byte[] input = Files.readAllBytes(dir.resolve((String) e[1]));
            cases.add(new Case((String) e[0], SignaturePackaging.ENVELOPED,
                    List.of(new Doc((String) e[1], input, MimeTypeEnum.XML, false)), (SignatureAlgorithm) e[4], EXCLUSIVE,
                    (String) e[2], (String) e[3]));
        }
        // DSS signs the same content detached, an hour later, as the second signer of tests/integration/dss_xades_co_sign.rs; it
        // is compared with rades' co-signature alone. DSS cannot wrap an enveloping signature and its co-signature in
        // a new root, so `enveloping-cosign` and `autofirma-enveloping-rsa-cosign` are not comparable.
        byte[] content = Files.readAllBytes(dir.resolveSibling("pki").resolve("content.txt"));
        SignatureAlgorithm ecdsa = SignatureAlgorithm.ECDSA_SHA256;
        cases.add(new Case("detached-bytes-cosign", SignaturePackaging.DETACHED, List.of(text), ecdsa, EXCLUSIVE));
        cases.add(new Case("detached-digest-cosign", SignaturePackaging.DETACHED,
                List.of(new Doc("hello.txt", hello, MimeTypeEnum.TEXT, true)), ecdsa, EXCLUSIVE));
        cases.add(new Case("autofirma-externally-detached-rsa-cosign", SignaturePackaging.DETACHED,
                List.of(new Doc("content.txt", content, MimeTypeEnum.TEXT, false)), ecdsa, EXCLUSIVE));
        cases.addAll(XadesCountersigns.cases(dir));
        cases.addAll(XadesFacturae.cases(dir));
        Map<String, EncryptionAlgorithm> schemes = new TreeMap<>(Map.of(
                "rsa", EncryptionAlgorithm.RSA, "pss", EncryptionAlgorithm.RSASSA_PSS, "ecdsa", EncryptionAlgorithm.ECDSA));
        for (Map.Entry<String, EncryptionAlgorithm> scheme : schemes.entrySet()) {
            for (String digest : List.of("sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512")) {
                if (scheme.getKey().equals("rsa") && digest.startsWith("sha3-")) {
                    continue;
                }
                DigestAlgorithm algorithm = DigestAlgorithm.valueOf(digest.toUpperCase().replace('-', '_'));
                cases.add(new Case("enveloping-" + scheme.getKey() + "-" + digest, hello, MimeTypeEnum.TEXT,
                        SignatureAlgorithm.getAlgorithm(scheme.getValue(), algorithm), EXCLUSIVE));
            }
        }
        return cases;
    }

    /** DSS signs a manifest it is given as an XML document with an `Id`; it adds no `DataObjectFormat` for the members. */
    private static DSSDocument manifestDocument(Case c) {
        StringBuilder xml = new StringBuilder("<ds:Manifest xmlns:ds=\"" + XadesFields.DS + "\" Id=\"manifest\">");
        for (Doc d : c.documents()) {
            String digest = java.util.Base64.getEncoder().encodeToString(new InMemoryDocument(d.content()).getDigestValue(DigestAlgorithm.SHA256));
            xml.append("<ds:Reference Id=\"").append(d.name()).append("\" URI=\"").append(d.name())
                    .append("\"><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>")
                    .append(digest).append("</ds:DigestValue></ds:Reference>");
        }
        xml.append("</ds:Manifest>");
        return new InMemoryDocument(xml.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8), "manifest.xml",
                MimeTypeEnum.XML);
    }

    private static byte[] sign(Path pki, Case c) throws Exception {
        boolean ec = c.algorithm().getEncryptionAlgorithm() == EncryptionAlgorithm.ECDSA;
        Path store = pki.resolve(ec ? "signer-ecdsa.p12" : "signer-rsa.p12");
        try (Pkcs12SignatureToken token =
                new Pkcs12SignatureToken(store.toFile(), new PasswordProtection("rades".toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            boolean counter = "countersign".equals(c.form());
            XAdESSignatureParameters parameters = counter ? new XAdESCounterSignatureParameters() : new XAdESSignatureParameters();
            parameters.setSignatureLevel(SignatureLevel.XAdES_BASELINE_B);
            if (!counter) {
                parameters.setSignaturePackaging(c.packaging());
            }
            parameters.setSigningCertificate(key.getCertificate());
            parameters.setDigestAlgorithm(c.algorithm().getDigestAlgorithm());
            parameters.setSigningCertificateDigestMethod(c.algorithm().getDigestAlgorithm());
            parameters.setEncryptionAlgorithm(c.algorithm().getEncryptionAlgorithm());
            parameters.setSignedInfoCanonicalizationMethod(c.c14n());
            parameters.setSignedPropertiesCanonicalizationMethod(c.c14n());
            parameters.setSignKeyInfo(c.name().contains("keyinfo") || c.name().startsWith("facturae"));
            parameters.setKeyInfoCanonicalizationMethod(c.c14n());
            long time = c.name().contains("countersign") ? SIGNING_TIME + 3 * 3600
                    : c.name().contains("cosign") ? SIGNING_TIME + 3600 : SIGNING_TIME;
            parameters.bLevel().setSigningDate(new Date(time * 1000));
            parameters.setManifestSignature(c.manifest());
            if (c.placeAndRoles()) {
                SignerLocation location = new SignerLocation();
                location.setCountry("ES");
                location.setLocality("Testville");
                location.setStreetAddress("1 Test Street");
                location.setStateOrProvince("Test Province");
                location.setPostalCode("00000");
                parameters.bLevel().setSignerLocation(location);
                parameters.bLevel().setClaimedSignerRoles(List.of("supplier", "tester"));
            }
            if (!XadesFacturae.roles(c.name()).isEmpty()) {
                parameters.bLevel().setClaimedSignerRoles(XadesFacturae.roles(c.name()));
            }
            if (!c.commitments().isEmpty()) {
                parameters.bLevel().setCommitmentTypeIndications(c.commitments());
            }
            if (c.name().endsWith("-commitment-objects")) {
                parameters.bLevel().setCommitmentTypeIndications(XadesCommitments.objects(parameters.getDeterministicId()));
            }
            if (c.contentTimeStamp() != null) {
                parameters.setContentTimestamps(List.of(XadesContentStamps.token(tsa, c.contentTimeStamp(), c.c14n())));
            }
            if (c.name().contains("-individual-")) {
                XadesIndividualStamps.apply(parameters, c.name(), tsa, c.c14n());
            }
            if (c.policy() != null) {
                parameters.bLevel().setSignaturePolicy(c.policy());
            }
            XAdESService service = new XAdESService(new CommonCertificateVerifier());
            List<DSSDocument> documents = new ArrayList<>();
            if (c.manifest()) {
                documents.add(manifestDocument(c));
            }
            for (Doc d : c.manifest() ? List.<Doc>of() : c.documents()) {
                if (d.digestOnly()) {
                    DigestDocument digest = new DigestDocument(c.algorithm().getDigestAlgorithm(),
                            new InMemoryDocument(d.content()).getDigestValue(c.algorithm().getDigestAlgorithm()));
                    digest.setName(d.name());
                    digest.setMimeType(d.mimeType());
                    documents.add(digest);
                } else {
                    documents.add(new InMemoryDocument(d.content(), d.name(), d.mimeType()));
                }
            }
            if (counter) {
                return XadesCountersigns.sign(service, (XAdESCounterSignatureParameters) parameters, documents.get(0), c,
                        token, key);
            }
            if (c.form() != null) {
                DSSDocument document = documents.get(0);
                List<DSSTransform> transforms = new ArrayList<>();
                transforms.add(c.form().equals("alone")
                        ? new EnvelopedSignatureTransform() : new XPath2FilterEnvelopedSignatureTransform());
                transforms.add(new CanonicalizationTransform(c.contentC14n()));
                DSSReference reference = new DSSReference();
                reference.setId("r-1");
                reference.setUri("");
                reference.setContents(document);
                reference.setDigestMethodAlgorithm(c.algorithm().getDigestAlgorithm());
                reference.setTransforms(transforms);
                parameters.setReferences(List.of(reference));
                ToBeSigned data = service.getDataToSign(document, parameters);
                return DSSUtils.toByteArray(service.signDocument(document, parameters, token.sign(data, c.algorithm(), key)));
            }
            ToBeSigned data = service.getDataToSign(documents, parameters);
            return DSSUtils.toByteArray(service.signDocument(documents, parameters, token.sign(data, c.algorithm(), key)));
        }
    }
}
