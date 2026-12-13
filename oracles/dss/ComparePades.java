///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS eu.europa.ec.joinup.sd-dss:dss-pades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-pades-pdfbox:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-token:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-crl-parser-stream:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-cms-object:6.5.1
//DEPS org.slf4j:slf4j-nop:2.0.17
//SOURCES Fields.java
//SOURCES PadesDifferences.java
//SOURCES PadesEncrypted.java
//SOURCES PadesStamps.java
//SOURCES PdfFields.java

import eu.europa.esig.dss.enumerations.CertificationPermission;
import eu.europa.esig.dss.enumerations.CommitmentTypeEnum;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.Policy;
import eu.europa.esig.dss.model.TimestampBinary;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.PAdESTimestampParameters;
import eu.europa.esig.dss.pades.SignatureFieldParameters;
import eu.europa.esig.dss.pades.SignatureImageTextParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.Pkcs12SignatureToken;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore.PasswordProtection;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import java.util.TreeSet;
import java.util.function.Consumer;
import org.bouncycastle.tsp.TimeStampResponse;

/** Signs the PDFs of `tests/pades` with DSS and fails on any field that differs from rades' and is not expected to. */
public class ComparePades {
    private static final long SIGNING_TIME = 1_792_584_000L;

    /** The last revision of `tests/pades/<name>.pdf` is the signature to compare; DSS signs what comes before it. */
    private record Case(String name, SignatureAlgorithm algorithm, String signer, Consumer<PAdESSignatureParameters> options,
            String newField, String existingField) {
        Case(String name, SignatureAlgorithm algorithm, String signer, Consumer<PAdESSignatureParameters> options) {
            this(name, algorithm, signer, options, null, null);
        }

        Case(String name, SignatureAlgorithm algorithm, String signer, Consumer<PAdESSignatureParameters> options,
                String newField) {
            this(name, algorithm, signer, options, newField, null);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 2 && args.length != 3) {
            System.err.println("usage: ComparePades <test PKI directory> <rades PDFs> [directory for DSS' PDFs]");
            System.exit(2);
        }
        Path pki = Path.of(args[0]);
        PadesStamps.jpegs = Path.of(args[1]).resolveSibling("jpeg");
        Map<String, String> passwords = PadesEncrypted.passwords(Path.of(args[1]));
        int unexpected = 0;
        List<Case> cases = cases(pki);
        cases.addAll(encrypted(passwords.keySet()));
        for (Case c : cases) {
            byte[] signed = Files.readAllBytes(Path.of(args[1]).resolve(c.name() + ".pdf"));
            // PDFBox takes the empty password for none.
            String password = passwords.getOrDefault(c.name() + ".pdf", "");
            byte[] theirs = sign(pki, c, withoutLastRevision(signed), password);
            if (args.length == 3) {
                Files.write(Path.of(args[2]).resolve(c.name() + ".pdf"), theirs);
            }
            Map<String, String> dss = PdfFields.of(theirs, password);
            Map<String, String> ours = PdfFields.of(signed, password);
            TreeSet<String> names = new TreeSet<>(dss.keySet());
            names.addAll(ours.keySet());
            int before = unexpected;
            for (String field : names) {
                String a = dss.getOrDefault(field, "absent");
                String b = ours.getOrDefault(field, "absent");
                if (!a.equals(b) && !PadesDifferences.accepted(field.split(" @")[0], a, b)) {
                    unexpected++;
                    System.out.println("DIFFERS  " + c.name() + ": " + field + "\n  DSS   " + a + "\n  rades " + b);
                }
            }
            if (before == unexpected) {
                System.out.println("ok       " + c.name() + ": " + names.size() + " fields");
            }
        }
        if (unexpected > 0) {
            System.err.println(unexpected + " unexpected differences with DSS");
            System.exit(1);
        }
        System.out.println("rades signs PDFs like DSS on " + cases.size() + " cases");
    }

    /** Those of `tests/pades_encrypted_sign.rs`, but the tampered ones and those whose strings DSS encrypts against `/StrF`. */
    private static List<Case> encrypted(Iterable<String> files) {
        List<Case> cases = new ArrayList<>();
        for (String file : files) {
            String name = file.replace(".pdf", "");
            if (name.startsWith("certified-") && name.endsWith("-then-new-field")) {
                cases.add(new Case(name, SignatureAlgorithm.ECDSA_SHA256, "signer-ecdsa", PadesEncrypted.TEXTS));
            } else if (name.startsWith("certified-")) {
                cases.add(new Case(name, SignatureAlgorithm.RSA_SHA256, "signer-rsa",
                        p -> p.setPermission(CertificationPermission.MINIMAL_CHANGES_PERMITTED), null, "Approval"));
            } else if (!name.matches(".*-(tampered-reason|clear-strings|attachments)")) {
                cases.add(rsa(name, PadesEncrypted.TEXTS));
            }
        }
        return cases;
    }

    private static List<Case> cases(Path pki) {
        CertificateToken intermediate = DSSUtils.loadCertificate(pki.resolve("intermediate.crt").toFile());
        CertificateToken root = DSSUtils.loadCertificate(pki.resolve("root.crt").toFile());
        Consumer<PAdESSignatureParameters> none = p -> {};
        List<Case> cases = new ArrayList<>(List.of(
                rsa("bb-form-direct", none),
                rsa("bb-form-referenced", none),
                rsa("bb-form-no-fields", none),
                rsa("bb-extensions-other", none),
                rsa("bb-extensions-esic", none),
                rsa("bb-extensions-referenced", none),
                rsa("bb-version-1-4", none),
                rsa("bb-version-2-0", none),
                rsa("bb-chain", p -> p.setCertificateChain(p.getSigningCertificate(), intermediate, root)),
                rsa("bb-xref-stream", none),
                rsa("bb-xref-stream-predictor", none),
                rsa("bb-object-stream", none),
                rsa("bb-object-stream-predictor", none),
                rsa("bb-hybrid", none),
                rsa("bb-linearized", none),
                rsa("bb-linearized-xref-stream", none),
                new Case("bb-field-name", SignatureAlgorithm.RSA_SHA256, "signer-rsa", none, "Año 1"),
                existing("bb-existing-field-simple", "Sign"),
                existing("bb-existing-field-nested", "Form.Sign"),
                existing("bb-existing-field-widget", "Sign"),
                rsa("bb-options-texts", p -> {
                    p.setReason("Approval");
                    p.setLocation("Sevilla");
                    p.setContactInfo("sign@example.org");
                    p.setSignerName("Test Signer");
                }),
                rsa("bb-options-texts-utf16", p -> {
                    p.setReason("Aprobación \u4e2d");
                    p.setSignerName("Ana");
                }),
                rsa("bb-options-roles", p -> p.bLevel().setClaimedSignerRoles(List.of("supplier"))),
                rsa("bb-options-commitment",
                        p -> p.bLevel().setCommitmentTypeIndications(List.of(CommitmentTypeEnum.ProofOfApproval))),
                rsa("bb-options-policy", p -> p.bLevel().setSignaturePolicy(agePolicy())),
                rsa("bb-options-all", p -> {
                    p.setLocation("Sevilla");
                    p.setContactInfo("sign@example.org");
                    p.setSignerName("Test Signer");
                    p.bLevel().setClaimedSignerRoles(List.of("supplier", "auditor"));
                    p.bLevel().setCommitmentTypeIndications(List.of(CommitmentTypeEnum.ProofOfApproval));
                    p.bLevel().setSignaturePolicy(agePolicy());
                })));
        cases.addAll(List.of(
                new Case("multi-two", SignatureAlgorithm.ECDSA_SHA256, "signer-ecdsa", none),
                rsa("multi-three", none),
                rsa("foreign-adbe-pkcs7-detached", none),
                rsa("foreign-adbe-pkcs7-sha1", none),
                rsa("foreign-unknown", none),
                rsa("foreign-undecodable", none),
                rsa("autofirma-rsa-then-rades", none),
                rsa("autofirma-rsa-ecdsa-then-rades", none)));
        for (CertificationPermission permission : CertificationPermission.values()) {
            String name = "certified-" + permission.getCode();
            cases.add(rsa(name, p -> p.setPermission(permission)));
            if (permission != CertificationPermission.NO_CHANGE_PERMITTED) {
                cases.add(new Case(name + "-then-new-field", SignatureAlgorithm.ECDSA_SHA256, "signer-ecdsa", none));
                cases.add(new Case(name + "-then-existing-field", SignatureAlgorithm.ECDSA_SHA256, "signer-ecdsa", none,
                        null, "Approval"));
            }
        }
        for (String action : List.of("all", "include", "exclude")) {
            cases.add(existing("lock-" + action, "Approval"));
            if (!action.equals("all")) {
                cases.add(new Case("lock-" + action + "-then-existing-field", SignatureAlgorithm.ECDSA_SHA256, "signer-ecdsa",
                        none, null, "Review"));
                // DSS cannot tell that an `Exclude` names the field it would choose, so it is told the name.
                cases.add(new Case("lock-" + action + "-then-new-field", SignatureAlgorithm.ECDSA_SHA256, "signer-ecdsa", none,
                        action.equals("exclude") ? "Signature1" : null));
            }
        }
        cases.add(new Case("lock-certified", SignatureAlgorithm.RSA_SHA256, "signer-rsa",
                p -> p.setPermission(CertificationPermission.MINIMAL_CHANGES_PERMITTED), null, "Approval"));
        cases.addAll(List.of(
                rsa("bt-rsa", none),
                new Case("bt-ecdsa", SignatureAlgorithm.ECDSA_SHA256, "signer-ecdsa", none),
                new Case("bt-multi", SignatureAlgorithm.ECDSA_SHA256, "signer-ecdsa", none),
                rsa("bt-certified", p -> p.setPermission(CertificationPermission.NO_CHANGE_PERMITTED)),
                rsa("bt-doc-rsa", none),
                rsa("bt-doc-xref-stream", none),
                rsa("bt-doc-certified", none),
                rsa("bt-doc-locked-all", none),
                rsa("bt-doc-locked-include", none),
                rsa("bt-roles", p -> p.bLevel().setClaimedSignerRoles(List.of("supplier"))),
                rsa("bt-policy", p -> {
                    p.bLevel().setSignaturePolicy(agePolicy());
                    p.bLevel().setCommitmentTypeIndications(List.of(CommitmentTypeEnum.ProofOfApproval));
                }),
                rsa("bb-content", none),
                rsa("bt-content", none),
                rsa("bt-content-all", p -> {
                    p.bLevel().setClaimedSignerRoles(List.of("supplier"));
                    p.bLevel().setSignaturePolicy(agePolicy());
                    p.bLevel().setCommitmentTypeIndications(List.of(CommitmentTypeEnum.ProofOfApproval));
                })));
        // The box of `tests/pades_stamp.rs`, from the upper left corner of the page once turned.
        cases.addAll(List.of(
                rsa("bb-stamp-0", PadesStamps.rubric(null, true, 0)),
                rsa("bb-stamp-90", PadesStamps.rubric(null, true, 1)),
                rsa("bb-stamp-180", PadesStamps.rubric(null, true, 2)),
                rsa("bb-stamp-270", PadesStamps.rubric(null, true, 3)),
                existingStamp("bb-stamp-field-0"),
                existingStamp("bb-stamp-field-90"),
                existingStamp("bb-stamp-field-180"),
                existingStamp("bb-stamp-field-270"),
                existingStamp("bb-stamp-field-kid")));
        // The rubric alone is `gray.jpg` and the one with a text, `rgb.jpg`.
        for (int i = 0; i < 4; i++) {
            int rotate = 90 * i;
            cases.add(rsa("bb-rubric-" + rotate, PadesStamps.rubric("gray", false, i)));
            cases.add(rsa("bb-rubric-text-" + rotate, PadesStamps.rubric("rgb", true, i)));
        }
        Map<String, String> curves = Map.of("256", "signer-ecdsa", "384", "signer-ecdsa-p384", "512", "signer-ecdsa-p521");
        for (String digest : List.of("sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512")) {
            DigestAlgorithm algorithm = DigestAlgorithm.valueOf(digest.toUpperCase().replace('-', '_'));
            String signer = curves.get(digest.substring(digest.length() - 3));
            String curve = signer.equals("signer-ecdsa") ? "p256" : signer.substring("signer-ecdsa-".length());
            cases.add(new Case("bb-rsa-" + digest,
                    SignatureAlgorithm.getAlgorithm(EncryptionAlgorithm.RSA, algorithm), "signer-rsa", none));
            cases.add(new Case("bb-rsapss-" + digest,
                    SignatureAlgorithm.getAlgorithm(EncryptionAlgorithm.RSASSA_PSS, algorithm), "signer-rsa", none));
            cases.add(new Case("bb-ecdsa-" + curve + "-" + digest,
                    SignatureAlgorithm.getAlgorithm(EncryptionAlgorithm.ECDSA, algorithm), signer, none));
        }
        return cases;
    }

    private static Case existing(String name, String field) {
        return new Case(name, SignatureAlgorithm.RSA_SHA256, "signer-rsa", p -> {}, null, field);
    }

    /** The field `Approval` takes the text of `tests/pades_stamp.rs` in the box it already has. */
    private static Case existingStamp(String name) {
        return new Case(name, SignatureAlgorithm.RSA_SHA256, "signer-rsa", p -> {
            SignatureImageTextParameters text = new SignatureImageTextParameters();
            text.setText("Ana");
            p.getImageParameters().setTextParameters(text);
        }, null, "Approval");
    }

    private static Policy agePolicy() {
        Policy policy = new Policy();
        policy.setId("2.16.724.1.3.1.1.2.1.9");
        policy.setDigestAlgorithm(DigestAlgorithm.SHA1);
        policy.setDigestValue(java.util.Base64.getDecoder().decode("G7roucf600+f03r/o0bAOQ6WAs0="));
        policy.setSpuri("https://sede.administracion.gob.es/politica_de_firma_anexo_1.pdf");
        return policy;
    }

    private static Case rsa(String name, Consumer<PAdESSignatureParameters> options) {
        return new Case(name, SignatureAlgorithm.RSA_SHA256, "signer-rsa", options);
    }

    /** Answers any request with the token rades added: it stamps rades' signature value, which is not DSS'. */
    private static TSPSource recordedTimeStamp(Path pki, String name) throws Exception {
        return recordedToken(pki, name.startsWith("bt-doc-") ? name : name.replace("bt-", "bt-pades-"));
    }

    private static TSPSource recordedToken(Path pki, String file) throws Exception {
        Path response = pki.resolveSibling("tsa").resolve(file + ".tsr");
        byte[] token = new TimeStampResponse(Files.readAllBytes(response)).getTimeStampToken().getEncoded();
        return (algorithm, digest) -> new TimestampBinary(token);
    }

    private static byte[] withoutLastRevision(byte[] pdf) {
        // One byte is one character, so the offsets hold.
        String text = new String(pdf, StandardCharsets.ISO_8859_1);
        int end = text.lastIndexOf("%%EOF", text.lastIndexOf("%%EOF") - 1) + "%%EOF\n".length();
        return Arrays.copyOf(pdf, end);
    }

    /** DSS adds a document time stamp to `pdf`, answered with the token rades got. */
    private static byte[] timeStamp(Path pki, Case c, byte[] pdf) throws Exception {
        PAdESService service = new PAdESService(new CommonCertificateVerifier());
        service.setTspSource(recordedTimeStamp(pki, c.name()));
        PAdESTimestampParameters parameters = new PAdESTimestampParameters();
        parameters.setDigestAlgorithm(DigestAlgorithm.SHA256);
        return DSSUtils.toByteArray(service.timestamp(new InMemoryDocument(pdf), parameters));
    }

    private static byte[] sign(Path pki, Case c, byte[] pdf, String password) throws Exception {
        if (c.name().startsWith("bt-doc-")) {
            return timeStamp(pki, c, pdf);
        }
        try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(pki.resolve(c.signer() + ".p12").toFile(),
                new PasswordProtection("rades".toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            PAdESSignatureParameters parameters = new PAdESSignatureParameters();
            parameters.setSignatureLevel(SignatureLevel.PAdES_BASELINE_B);
            parameters.setSigningCertificate(key.getCertificate());
            parameters.setDigestAlgorithm(c.algorithm().getDigestAlgorithm());
            parameters.setEncryptionAlgorithm(c.algorithm().getEncryptionAlgorithm());
            parameters.bLevel().setSigningDate(new Date(SIGNING_TIME * 1000));
            parameters.setSigningTimeZone(TimeZone.getTimeZone("UTC"));
            if (!password.isEmpty()) {
                parameters.setPasswordProtection(password.toCharArray());
            }
            c.options().accept(parameters);
            PAdESService service = new PAdESService(new CommonCertificateVerifier());
            DSSDocument document = new InMemoryDocument(pdf);
            if (c.name().contains("-content")) {
                service.setTspSource(recordedToken(pki, "bt-pades-ct-" + c.name().substring(3)));
                parameters.getContentTimestampParameters().setDigestAlgorithm(parameters.getDigestAlgorithm());
                parameters.setContentTimestamps(List.of(service.getContentTimestamp(document, parameters)));
            }
            if (c.name().startsWith("bt-")) {
                parameters.setSignatureLevel(SignatureLevel.PAdES_BASELINE_T);
                service.setTspSource(recordedTimeStamp(pki, c.name()));
            }
            if (c.newField() != null) {
                // DSS only names a field it adds in a revision of its own, before the signature.
                SignatureFieldParameters field = new SignatureFieldParameters();
                field.setFieldId(c.newField());
                document = service.addNewSignatureField(document, field);
                parameters.getImageParameters().setFieldParameters(field);
            }
            if (c.existingField() != null) {
                SignatureFieldParameters field = new SignatureFieldParameters();
                field.setFieldId(c.existingField());
                parameters.getImageParameters().setFieldParameters(field);
            }
            ToBeSigned data = service.getDataToSign(document, parameters);
            return DSSUtils.toByteArray(service.signDocument(document, parameters, token.sign(data, c.algorithm(), key)));
        }
    }
}
