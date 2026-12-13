///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS eu.europa.ec.joinup.sd-dss:dss-pades-pdfbox:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-validation:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-policy-jaxb:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-token:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-crl-parser-stream:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-cms-object:6.5.1
//DEPS org.slf4j:slf4j-nop:2.0.17
//SOURCES Fields.java

import eu.europa.esig.dss.enumerations.*;
import eu.europa.esig.dss.model.*;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.diagnostic.*;
import eu.europa.esig.dss.pades.*;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.*;
import eu.europa.esig.dss.spi.x509.tsp.*;
import eu.europa.esig.dss.token.*;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import java.io.File;
import java.nio.file.*;
import java.security.KeyFactory;
import java.security.KeyStore.PasswordProtection;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.*;
import java.util.stream.*;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.cos.*;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.interactive.digitalsignature.PDSignature;

/**
 * `validate <pki> <policy> <dir>`: what DSS says of every `<case>.pdf`.
 * `earlier <pki> <policy> <dir>`: whether the signatures of `<case>.in.pdf` get the same verdict in `<case>.pdf`.
 * `compare <pki> <dir>`: signs every `<case>.in.pdf` with DSS and compares the last signature with that of `<case>.pdf`.
 */
public class ComparePades {
    public static void main(String[] args) throws Exception {
        Path pki = Path.of(args[1]);
        if (args[0].equals("validate")) {
            validate(pki, new File(args[2]), Path.of(args[3]));
        } else if (args[0].equals("earlier")) {
            earlier(pki, new File(args[2]), Path.of(args[3]));
        } else {
            compare(pki, Path.of(args[2]));
        }
        System.exit(0);
    }

    static List<Path> files(Path dir, String suffix) throws Exception {
        try (Stream<Path> all = Files.list(dir)) {
            return all.filter(p -> p.toString().endsWith(suffix)).sorted().toList();
        }
    }

    static CommonCertificateVerifier verifier(Path pki) {
        CommonTrustedCertificateSource trusted = new CommonTrustedCertificateSource();
        trusted.addCertificate(DSSUtils.loadCertificate(pki.resolve("root.crt").toFile()));
        CommonCertificateSource adjunct = new CommonCertificateSource();
        adjunct.addCertificate(DSSUtils.loadCertificate(pki.resolve("intermediate.crt").toFile()));
        CommonCertificateVerifier verifier = new CommonCertificateVerifier();
        verifier.setTrustedCertSources(trusted);
        verifier.setAdjunctCertSources(adjunct);
        verifier.setAIASource(null);
        verifier.setOcspSource(null);
        verifier.setCrlSource(null);
        return verifier;
    }

    static void validate(Path pki, File policy, Path dir) throws Exception {
        Map<String, Integer> totals = new TreeMap<>();
        for (Path file : files(dir, ".pdf")) {
            if (file.toString().endsWith(".in.pdf")) {
                continue;
            }
            String name = file.getFileName().toString();
            String ours;
            try {
                SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(new FileDocument(file.toFile()));
                validator.setCertificateVerifier(verifier(pki));
                Reports reports = validator.validateDocument(policy);
                SimpleReport report = reports.getSimpleReport();
                DiagnosticData data = reports.getDiagnosticData();
                List<String> all = new ArrayList<>();
                ours = "absent";
                for (String id : report.getSignatureIdList()) {
                    SignatureWrapper s = data.getSignatureById(id);
                    Set<String> notes = new TreeSet<>();
                    report.getAdESValidationErrors(id).forEach(m -> notes.add("E:" + m.getValue()));
                    report.getAdESValidationWarnings(id).stream().map(m -> m.getValue())
                            .filter(m -> !m.contains("revocation") && !m.contains("Revocation")).forEach(m -> notes.add("W:" + m));
                    String verdict = report.getIndication(id) + " " + report.getSignatureFormat(id)
                            + (report.getSubIndication(id) == null ? "" : " " + report.getSubIndication(id));
                    all.add(s.getFirstFieldName() + " " + verdict + " " + notes
                            + s.getTimestampList().stream().map(t -> " " + t.getType() + "=" + report.getIndication(t.getId())).toList());
                    CertificateWrapper signer = s.getSigningCertificate();
                    if (signer != null && signer.getCommonName() != null && signer.getCommonName().toLowerCase().contains("rades")) {
                        ours = verdict + " " + notes;
                    }
                }
                System.out.println(name + "\n    " + String.join("\n    ", all));
            } catch (Exception e) {
                ours = "EXCEPTION " + e;
                System.out.println(name + " " + ours);
            }
            totals.merge(ours, 1, Integer::sum);
        }
        totals.forEach((k, v) -> System.out.println("TOTAL " + v + " " + k));
    }

    static void earlier(Path pki, File policy, Path dir) throws Exception {
        Map<String, Integer> totals = new TreeMap<>();
        for (Path input : files(dir, ".in.pdf")) {
            for (String kind : List.of(".pdf", ".t.pdf")) {
                Path output = Path.of(input.toString().replace(".in.pdf", kind));
                if (!Files.exists(output)) {
                    continue;
                }
                Map<String, String> before = verdicts(pki, policy, input);
                Map<String, String> after = verdicts(pki, policy, output);
                before.forEach((id, verdict) -> {
                    boolean same = verdict.equals(after.get(id));
                    totals.merge(same ? "earlier signatures unchanged" : "earlier signatures CHANGED", 1, Integer::sum);
                    if (!same) {
                        System.out.println(output.getFileName() + "\n    before " + verdict + "\n    after  " + after.get(id));
                    }
                });
            }
        }
        totals.forEach((k, v) -> System.out.println("TOTAL " + v + " " + k));
    }

    static Map<String, String> verdicts(Path pki, File policy, Path file) {
        Map<String, String> verdicts = new TreeMap<>();
        SignedDocumentValidator validator;
        try {
            validator = SignedDocumentValidator.fromDocument(new FileDocument(file.toFile()));
        } catch (UnsupportedOperationException e) {
            return verdicts;
        }
        validator.setCertificateVerifier(verifier(pki));
        Reports reports = validator.validateDocument(policy);
        SimpleReport report = reports.getSimpleReport();
        for (String id : report.getSignatureIdList()) {
            Set<String> notes = new TreeSet<>();
            report.getAdESValidationErrors(id).forEach(m -> notes.add("E:" + m.getValue()));
            report.getAdESValidationWarnings(id).forEach(m -> notes.add("W:" + m.getValue()));
            verdicts.put(id, report.getIndication(id) + " " + report.getSubIndication(id) + " " + report.getSignatureFormat(id) + " " + notes);
        }
        return verdicts;
    }

    static TSPSource tsa(Path pki) throws Exception {
        String pem = Files.readString(pki.resolve("tsa.key")).replaceAll("-----[^-]+-----|\\s", "");
        byte[] der = Base64.getDecoder().decode(pem);
        PrivateKey key = null;
        for (String kind : List.of("RSA", "EC")) {
            try {
                key = KeyFactory.getInstance(kind).generatePrivate(new PKCS8EncodedKeySpec(der));
            } catch (java.security.spec.InvalidKeySpecException e) {
                // the other kind
            }
        }
        CertificateToken certificate = DSSUtils.loadCertificate(pki.resolve("tsa.crt").toFile());
        KeyEntityTSPSource source = new KeyEntityTSPSource(key, certificate, List.of(certificate));
        source.setTsaPolicy("1.2.3.4.1");
        return source;
    }

    static void compare(Path pki, Path dir) throws Exception {
        Map<String, Integer> totals = new TreeMap<>();
        for (Path input : files(dir, ".in.pdf")) {
            String name = input.getFileName().toString().replace(".in.pdf", "");
            byte[] theirs;
            try {
                theirs = sign(pki, name, Files.readAllBytes(input));
                Files.createDirectories(dir.resolve("dss"));
                Files.write(dir.resolve("dss").resolve(name + ".pdf"), theirs);
            } catch (Exception e) {
                System.out.println("DSS REFUSES " + name + ": " + e.getMessage()
                        + (Files.exists(dir.resolve(name + ".pdf")) ? "  (rades signs)" : "  (rades refuses too)"));
                totals.merge("dss refuses", 1, Integer::sum);
                continue;
            }
            if (!Files.exists(dir.resolve(name + ".pdf"))) {
                System.out.println("RADES REFUSES " + name + ", DSS signs");
                totals.merge("rades refuses, dss signs", 1, Integer::sum);
                continue;
            }
            Map<String, String> dss = fields(theirs);
            Map<String, String> ours = fields(Files.readAllBytes(dir.resolve(name + ".pdf")));
            TreeSet<String> keys = new TreeSet<>(dss.keySet());
            keys.addAll(ours.keySet());
            List<String> differing = new ArrayList<>();
            for (String key : keys) {
                String a = dss.getOrDefault(key, "absent");
                String b = ours.getOrDefault(key, "absent");
                if (!a.equals(b)) {
                    differing.add(key.replaceAll(" @.*", ""));
                    System.out.println("  " + name + ": " + key + "\n      DSS   " + cut(a) + "\n      rades " + cut(b));
                }
            }
            totals.merge("differs in " + differing, 1, Integer::sum);
        }
        totals.forEach((k, v) -> System.out.println("TOTAL " + v + " " + k));
    }

    static String cut(String s) {
        return s.length() > 160 ? s.substring(0, 160) + "…" : s;
    }

    /** The entries of the last signature dictionary and the fields of its CMS. */
    static Map<String, String> fields(byte[] pdf) throws Exception {
        try (PDDocument document = Loader.loadPDF(pdf)) {
            PDSignature last = document.getSignatureDictionaries().stream()
                    .max(Comparator.comparingInt(s -> s.getByteRange()[2])).orElseThrow();
            Map<String, String> fields = new TreeMap<>();
            for (Map.Entry<COSName, COSBase> entry : last.getCOSObject().entrySet()) {
                String key = entry.getKey().getName();
                if (!key.equals("Contents") && !key.equals("ByteRange")) {
                    fields.put("/" + key, text(entry.getValue()));
                }
            }
            int[] range = last.getByteRange();
            fields.put("covers the file", String.valueOf(range[0] == 0 && range[2] + range[3] == pdf.length));
            COSDictionary catalog = document.getDocumentCatalog().getCOSObject();
            fields.put("catalog /Perms", String.valueOf(catalog.containsKey(COSName.PERMS)));
            fields.put("catalog /Extensions", text(catalog.getDictionaryObject("Extensions")));
            fields.put("/SigFlags", String.valueOf(document.getDocumentCatalog().getAcroForm().getCOSObject().getInt("SigFlags")));
            byte[] cms = last.getContents(pdf);
            Map<String, String> all = Fields.of(trim(cms));
            boolean token = "ETSI.RFC3161".equals(last.getSubFilter());
            all.forEach((key, value) -> {
                // What changes with the bytes signed or the moment of the stamp.
                if (token || key.contains("1.2.840.113549.1.9.4 ") || key.contains("1.9.16.2.14 ") || key.contains("1.9.16.2.20 ")) {
                    value = "present";
                }
                if (!token || key.equals("eContentType")) {
                    fields.put("cms " + key, token ? all.get(key) : value);
                }
            });
            return fields;
        }
    }

    static byte[] trim(byte[] padded) throws Exception {
        return new org.bouncycastle.asn1.ASN1InputStream(padded).readObject().getEncoded();
    }

    static String text(COSBase value) {
        if (value instanceof COSObject o) {
            return o.getObject() instanceof COSDictionary d && d.containsKey(COSName.PAGES) ? "ref to catalog" : "ref " + text(o.getObject());
        }
        if (value instanceof COSDictionary d) {
            if (d.containsKey(COSName.PAGES)) {
                return "catalog";
            }
            return d.entrySet().stream().map(e -> e.getKey().getName() + "=" + text(e.getValue())).sorted().toList().toString();
        }
        if (value instanceof COSArray a) {
            return StreamSupport.stream(a.spliterator(), false).map(ComparePades::text).toList().toString();
        }
        return value instanceof COSString s ? s.getString() : value instanceof COSName n ? "/" + n.getName()
                : value instanceof COSInteger i ? String.valueOf(i.longValue()) : String.valueOf(value);
    }

    static byte[] sign(Path pki, String name, byte[] input) throws Exception {
        SignatureAlgorithm algorithm = algorithm(name);
        boolean ec = algorithm.getEncryptionAlgorithm() == EncryptionAlgorithm.ECDSA;
        Path store = pki.resolve(ec ? "signer-ecdsa.p12" : "signer-rsa.p12");
        try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(store.toFile(), new PasswordProtection("rades".toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            PAdESService service = new PAdESService(new CommonCertificateVerifier());
            service.setTspSource(tsa(pki));
            DSSDocument document = new InMemoryDocument(input, name + ".pdf", MimeTypeEnum.PDF);
            PAdESSignatureParameters p = new PAdESSignatureParameters();
            if (name.startsWith("t-document") || name.equals("t-both")) {
                if (name.equals("t-both")) {
                    throw new IllegalStateException("no such case in DSS");
                }
                p.setSignatureLevel(SignatureLevel.PAdES_BASELINE_T);
                return DSSUtils.toByteArray(service.extendDocument(document, p));
            }
            CertificateToken intermediate = DSSUtils.loadCertificate(pki.resolve("intermediate.crt").toFile());
            p.setSignatureLevel(name.startsWith("t-signature") ? SignatureLevel.PAdES_BASELINE_T : SignatureLevel.PAdES_BASELINE_B);
            p.setSigningCertificate(key.getCertificate());
            p.setCertificateChain(name.equals("only-signer") ? List.of(key.getCertificate())
                    : name.equals("with-root") ? List.of(key.getCertificate(), intermediate, DSSUtils.loadCertificate(pki.resolve("root.crt").toFile()))
                    : List.of(key.getCertificate(), intermediate));
            p.setDigestAlgorithm(algorithm.getDigestAlgorithm());
            p.setEncryptionAlgorithm(algorithm.getEncryptionAlgorithm());
            p.bLevel().setTrustAnchorBPPolicy(false);
            p.bLevel().setSigningDate(new Date(1_792_584_000_000L));
            p.setSigningTimeZone(TimeZone.getTimeZone("UTC"));
            options(p, name);
            if (name.startsWith("content-time-stamp")) {
                p.getContentTimestampParameters().setDigestAlgorithm(
                        name.endsWith("sha512") ? DigestAlgorithm.SHA512 : DigestAlgorithm.SHA256);
                p.setContentTimestamps(List.of(service.getContentTimestamp(document, p)));
                p.setContentSize(30_000);
            }
            ToBeSigned data = service.getDataToSign(document, p);
            return DSSUtils.toByteArray(service.signDocument(document, p, token.sign(data, algorithm, key)));
        }
    }

    static void options(PAdESSignatureParameters p, String name) {
        String field = null;
        if (name.endsWith("-existing") && !name.matches("(table|stream|hybrid)-existing")) {
            field = "second";
        } else if (name.matches("(table|stream|hybrid)-existing|certified-\\d|lock-first|lock-second|lock-all|lock-all-but-second")) {
            field = "first";
        }
        if (field != null) {
            SignatureImageParameters image = new SignatureImageParameters();
            image.getFieldParameters().setFieldId(field);
            p.setImageParameters(image);
        }
        if (name.matches("certified-\\d")) {
            p.setPermission(CertificationPermission.fromCode(name.charAt(10) - '0'));
        }
        switch (name) {
            case "dictionary" -> {
                p.setReason("DSS testing");
                p.setLocation("Luxembourg");
                p.setContactInfo("Jira");
                p.setSignerName("Ñandú 2");
            }
            case "large-space" -> p.setContentSize(100_000);
            case "roles" -> p.bLevel().setClaimedSignerRoles(List.of("supplier"));
            case "commitment" -> p.bLevel().setCommitmentTypeIndications(List.of(CommitmentTypeEnum.ProofOfOrigin));
            case "policy" -> {
                Policy policy = new Policy();
                policy.setId("1.2.3.4.5.6");
                policy.setDigestAlgorithm(DigestAlgorithm.SHA256);
                byte[] hash = new byte[32];
                Arrays.fill(hash, (byte) 0x5a);
                policy.setDigestValue(hash);
                p.bLevel().setSignaturePolicy(policy);
            }
            default -> { }
        }
    }

    static SignatureAlgorithm algorithm(String name) {
        for (String digest : List.of("sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512")) {
            DigestAlgorithm algorithm = DigestAlgorithm.valueOf(digest.toUpperCase().replace('-', '_'));
            for (var scheme : Map.of("rsa", EncryptionAlgorithm.RSA, "pss", EncryptionAlgorithm.RSASSA_PSS, "ecdsa", EncryptionAlgorithm.ECDSA).entrySet()) {
                if (name.equals(scheme.getKey() + "-" + digest)) {
                    return SignatureAlgorithm.getAlgorithm(scheme.getValue(), algorithm);
                }
            }
        }
        boolean ec = name.matches("(table|stream|hybrid)-second|(certified-\\d|lock-.*)-(existing|new-field)|t-signature-ecdsa|t-then-signed");
        return ec ? SignatureAlgorithm.ECDSA_SHA256 : SignatureAlgorithm.RSA_SHA256;
    }
}
