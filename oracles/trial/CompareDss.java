///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS eu.europa.ec.joinup.sd-dss:dss-pades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-pades-pdfbox:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-token:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-crl-parser-stream:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-cms-object:6.5.1
//DEPS org.slf4j:slf4j-nop:2.0.17
//SOURCES ../dss/Fields.java
//SOURCES ../dss/PdfFields.java

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.VisualSignatureRotation;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.SignatureImageTextParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.Pkcs12SignatureToken;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore.PasswordProtection;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import java.util.TreeMap;
import java.util.TreeSet;

/** Signs the same inputs with DSS: which ones its permissions allow, and which fields differ. */
public class CompareDss {
    private static Path pki;
    private static Path out;

    public static void main(String[] args) throws Exception {
        pki = Path.of(args[0]);
        Path in = Path.of(args[1]);
        out = Path.of(args[2]);
        Path theirs = Files.createDirectories(Path.of(args[3]));
        int same = 0, cases = 0;
        for (String cipher : List.of("rc4-40", "rc4-128", "aes-128", "aes-256")) {
            for (String permission : List.of("none", "fill", "annotate", "modify", "both", "all")) {
                for (String password : List.of("user", "owner")) {
                    for (String way : List.of("new", "existing")) {
                        String name = "enc-" + cipher + "-" + permission + "-" + password + "-" + way;
                        boolean rades = Files.exists(out.resolve(name + ".pdf"));
                        boolean dss;
                        try {
                            PAdESSignatureParameters p = new PAdESSignatureParameters();
                            p.setPasswordProtection(password.toCharArray());
                            if (way.equals("existing")) {
                                p.getImageParameters().getFieldParameters().setFieldId("Approval");
                            }
                            sign(in.resolve("enc-" + cipher + "-" + permission + ".pdf"), p);
                            dss = true;
                        } catch (Exception e) {
                            dss = false;
                        }
                        cases++;
                        same += dss == rades ? 1 : 0;
                        if (dss != rades) {
                            System.out.println("PERMISSION " + name + ": DSS " + dss + ", rades " + rades);
                        }
                    }
                }
            }
        }
        System.out.println(same + " of " + cases + " permission decisions are the same\n");

        Map<String, List<String>> differences = new TreeMap<>();
        int compared = 0;
        for (String cipher : List.of("rc4-40", "rc4-128", "aes-128", "aes-256", "aes-128-streams")) {
            String input = cipher.contains("streams") ? "enc-aes-128-all-streams" : "enc-" + cipher + "-all";
            for (String way : List.of("new", "existing")) {
                PAdESSignatureParameters p = new PAdESSignatureParameters();
                p.setPasswordProtection("owner".toCharArray());
                if (way.equals("new")) {
                    p.setReason("Razón (1)");
                } else {
                    p.getImageParameters().getFieldParameters().setFieldId("Approval");
                }
                compare(differences, input + "-owner-" + way, sign(in.resolve(input + ".pdf"), p), "owner", theirs);
                compared++;
            }
        }
        for (int rotation : new int[] {0, 90, 180, 270}) {
            for (String what : List.of("text", "rubric", "both")) {
                PAdESSignatureParameters p = visible(in, what);
                var field = p.getImageParameters().getFieldParameters();
                // The box 50 100 270 170 of a page of 420 by 595, from its upper left corner once turned.
                float[] box = switch (rotation) {
                    case 90 -> new float[] {100, 50, 70, 220};
                    case 180 -> new float[] {150, 100, 220, 70};
                    case 270 -> new float[] {425, 150, 70, 220};
                    default -> new float[] {50, 425, 220, 70};
                };
                field.setOriginX(box[0]);
                field.setOriginY(box[1]);
                field.setWidth(box[2]);
                field.setHeight(box[3]);
                field.setRotation(VisualSignatureRotation.AUTOMATIC);
                String name = "vis-" + what + "-" + rotation;
                compare(differences, name, sign(in.resolve("plain-" + rotation + ".pdf"), p), "", theirs);
                compared++;
            }
        }
        for (String input : List.of("field", "streams")) {
            PAdESSignatureParameters p = visible(in, "both");
            p.getImageParameters().getFieldParameters().setFieldId("Approval");
            compare(differences, "vis-existing-" + input, sign(in.resolve(input + ".pdf"), p), "", theirs);
            compared++;
        }
        System.out.println(compared + " cases compared");
        differences.forEach((difference, names) -> System.out.println(names.size() + " " + difference + "\n   " + names));
        System.exit(0);
    }

    private static PAdESSignatureParameters visible(Path in, String what) {
        PAdESSignatureParameters p = new PAdESSignatureParameters();
        if (!what.equals("rubric")) {
            SignatureImageTextParameters text = new SignatureImageTextParameters();
            text.setText("Firmado digitalmente por ÁNGELA MUÑOZ PRUEBA\nFecha: 21/10/2026");
            p.getImageParameters().setTextParameters(text);
        }
        if (!what.equals("text")) {
            p.getImageParameters().setImage(new FileDocument(in.resolve("rubric-rgb.jpg").toFile()));
        }
        return p;
    }

    private static void compare(Map<String, List<String>> differences, String name, byte[] theirs, String password, Path to)
            throws Exception {
        Files.write(to.resolve(name + ".pdf"), theirs);
        Map<String, String> dss = PdfFields.of(theirs, password);
        Map<String, String> ours = PdfFields.of(Files.readAllBytes(out.resolve(name + ".pdf")), password);
        TreeSet<String> names = new TreeSet<>(dss.keySet());
        names.addAll(ours.keySet());
        for (String field : names) {
            String a = dss.getOrDefault(field, "absent"), b = ours.getOrDefault(field, "absent");
            if (!a.equals(b)) {
                String difference = field + "\n   DSS   " + a + "\n   rades " + b;
                differences.computeIfAbsent(difference, k -> new ArrayList<>()).add(name);
            }
        }
    }

    private static byte[] sign(Path pdf, PAdESSignatureParameters parameters) throws Exception {
        try (Pkcs12SignatureToken token = new Pkcs12SignatureToken(pki.resolve("signer-rsa.p12").toFile(),
                new PasswordProtection("rades".toCharArray()))) {
            DSSPrivateKeyEntry key = token.getKeys().get(0);
            parameters.setSignatureLevel(SignatureLevel.PAdES_BASELINE_B);
            parameters.setSigningCertificate(key.getCertificate());
            CertificateToken intermediate = DSSUtils.loadCertificate(pki.resolve("intermediate.crt").toFile());
            parameters.setCertificateChain(key.getCertificate(), intermediate);
            parameters.setDigestAlgorithm(DigestAlgorithm.SHA256);
            parameters.bLevel().setSigningDate(new Date(1_792_584_000L * 1000));
            parameters.setSigningTimeZone(TimeZone.getTimeZone("UTC"));
            PAdESService service = new PAdESService(new CommonCertificateVerifier());
            DSSDocument document = new FileDocument(pdf.toFile());
            ToBeSigned data = service.getDataToSign(document, parameters);
            return DSSUtils.toByteArray(service.signDocument(document, parameters, token.sign(data, SignatureAlgorithm.RSA_SHA256, key)));
        }
    }
}
