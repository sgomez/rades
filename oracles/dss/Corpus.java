///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS eu.europa.ec.joinup.sd-dss:dss-pades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-pades-pdfbox:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-validation:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-policy-jaxb:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-crl-parser-stream:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-cms-object:6.5.1
//DEPS org.slf4j:slf4j-nop:2.0.17

import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.pades.validation.PDFDocumentValidator;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonCertificateSource;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Judges the output of `tests/integration/dss_pdfs.rs`: each `<id>.in.pdf` is a PDF of a DSS checkout, `<id>.pdf` has rades'
 * B-B signature on top and `<id>.t.pdf` a document time stamp after it; `<id>.password` opens the three. It prints the totals, and a line for every
 * earlier signature whose verdict or warnings changed and for every new signature DSS does not pass at its level.
 */
public class Corpus {
    private static final String ISSUER = "rades";

    public static void main(String[] args) throws Exception {
        if (args.length != 4) {
            System.err.println("usage: Corpus <policy> <root> <intermediate CA> <directory>");
            System.exit(2);
        }
        File policy = new File(args[0]);
        CommonCertificateVerifier verifier = verifier(Path.of(args[1]), Path.of(args[2]));
        Map<String, Integer> totals = new TreeMap<>();
        List<Path> inputs;
        try (Stream<Path> all = Files.list(Path.of(args[3]))) {
            inputs = all.filter(p -> p.toString().endsWith(".in.pdf")).sorted().toList();
        }
        for (Path input : inputs) {
            String id = input.getFileName().toString().replace(".in.pdf", "");
            String password = Files.readString(input.resolveSibling(id + ".password"));
            Map<String, String> before = verdicts(input, password, policy, verifier);
            for (String kind : List.of("", ".t")) {
                Path output = input.resolveSibling(id + kind + ".pdf");
                if (!Files.exists(output)) {
                    // The permissions of an encrypted PDF may allow no document time stamp.
                    continue;
                }
                String what = kind.isEmpty() ? "B-B" : "document time stamp";
                Map<String, String> after = verdicts(output, password, policy, verifier);
                totals.merge("files at " + what, 1, Integer::sum);
                for (Map.Entry<String, String> earlier : before.entrySet()) {
                    String now = after.get(earlier.getKey());
                    boolean same = kind.isEmpty() ? earlier.getValue().equals(now)
                            : now != null && sameButTimeStamp(earlier.getValue(), now);
                    totals.merge("earlier signatures " + (same ? "unchanged" : "CHANGED") + " at " + what, 1, Integer::sum);
                    if (!same) {
                        System.out.println(id + kind + " earlier\n    before " + earlier.getValue() + "\n    after  " + now);
                    }
                }
                Set<String> added = new TreeSet<>(after.keySet());
                added.removeAll(before.keySet());
                for (String key : added) {
                    String verdict = after.get(key);
                    boolean ours = verdict.startsWith(ISSUER + " ");
                    if (!ours) {
                        continue;
                    }
                    totals.merge("new signature " + verdict.substring(ISSUER.length() + 1).replaceAll(" \\[.*", "") + " at " + what, 1, Integer::sum);
                    if (!verdict.contains("TOTAL_PASSED")) {
                        System.out.println(id + kind + " new\n    " + verdict);
                    }
                }
            }
        }
        totals.forEach((k, v) -> System.out.println("TOTAL " + v + " " + k));
        System.exit(0);
    }

    /** The levels DSS names, from the lowest; anything else stands alone. */
    private static final List<String> LEVELS = List.of("B", "T", "LT", "LTA");
    private static final Pattern LEVEL = Pattern.compile("(?:BASELINE|PKCS7)-(B|T|LT|LTA) ");

    /**
     * Whether `after`, the verdict of an earlier signature with a document time stamp behind it, is the same as
     * `before` but for that time stamp and a level that is not lower, which the time stamp may raise.
     */
    static boolean sameButTimeStamp(String before, String after) {
        Matcher was = LEVEL.matcher(before);
        Matcher is = LEVEL.matcher(after);
        String plain = withoutLastTimeStamp(after);
        if (was.find() && is.find()) {
            if (LEVELS.indexOf(is.group(1)) < LEVELS.indexOf(was.group(1))) {
                return false;
            }
            return LEVEL.matcher(before).replaceFirst("L ").equals(LEVEL.matcher(plain).replaceFirst("L "))
                    || LEVEL.matcher(before).replaceFirst("L ").equals(LEVEL.matcher(after).replaceFirst("L "));
        }
        return before.equals(plain) || before.equals(after);
    }

    /** `after` without its last document time stamp, which is the one just added. */
    static String withoutLastTimeStamp(String after) {
        int at = after.lastIndexOf("DOCUMENT_TIMESTAMP=");
        if (at < 0) {
            return after;
        }
        int end = after.indexOf(']', at);
        String head = after.substring(0, at).replaceAll("[,\\s]+$", "");
        return head + after.substring(end);
    }

    /** Each signature's verdict, level and every warning, by the id DSS gives it; ours starts with the issuer's name. */
    static Map<String, String> verdicts(Path file, String password, File policy, CommonCertificateVerifier verifier) {
        Map<String, String> verdicts = new TreeMap<>();
        SignedDocumentValidator validator;
        try {
            validator = SignedDocumentValidator.fromDocument(new FileDocument(file.toFile()));
        } catch (UnsupportedOperationException e) {
            return verdicts;
        }
        validator.setCertificateVerifier(verifier);
        if (!password.isEmpty()) {
            ((PDFDocumentValidator) validator).setPasswordProtection(password.toCharArray());
        }
        Reports reports = validator.validateDocument(policy);
        SimpleReport report = reports.getSimpleReport();
        for (String id : report.getSignatureIdList()) {
            SignatureWrapper signature = reports.getDiagnosticData().getSignatureById(id);
            Set<String> notes = new TreeSet<>();
            report.getAdESValidationErrors(id).forEach(m -> notes.add("E:" + m.getValue()));
            report.getAdESValidationWarnings(id).stream().map(m -> m.getValue())
                    .filter(m -> !m.toLowerCase().contains("revocation")).forEach(m -> notes.add("W:" + m));
            String signer = signature.getSigningCertificate() == null ? null : signature.getSigningCertificate().getCommonName();
            String verdict = report.getIndication(id) + " " + report.getSubIndication(id) + " "
                    + report.getSignatureFormat(id) + " " + notes
                    + signature.getTimestampList().stream().map(t -> " " + t.getType() + "=" + report.getIndication(t.getId())).toList();
            boolean ours = signer != null && signer.toLowerCase().contains(ISSUER);
            verdicts.put(id, (ours ? ISSUER + " " : "") + verdict);
        }
        return verdicts;
    }

    static CommonCertificateVerifier verifier(Path root, Path intermediate) {
        CommonTrustedCertificateSource trusted = new CommonTrustedCertificateSource();
        trusted.addCertificate(DSSUtils.loadCertificate(root.toFile()));
        CommonCertificateSource adjunct = new CommonCertificateSource();
        adjunct.addCertificate(DSSUtils.loadCertificate(intermediate.toFile()));
        CommonCertificateVerifier verifier = new CommonCertificateVerifier();
        verifier.setTrustedCertSources(trusted);
        verifier.setAdjunctCertSources(adjunct);
        verifier.setAIASource(null);
        verifier.setOcspSource(null);
        verifier.setCrlSource(null);
        return verifier;
    }
}
