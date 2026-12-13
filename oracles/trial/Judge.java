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
import eu.europa.esig.dss.validation.reports.Reports;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;

/** What DSS says of each PDF in the manifest of `examples/visible_encrypted`: verdict, level and every warning. */
public class Judge {
    public static void main(String[] args) throws Exception {
        CommonCertificateVerifier verifier = verifier(Path.of(args[1]));
        Map<String, List<String>> groups = new TreeMap<>();
        Map<String, Integer> revisions = new TreeMap<>();
        int passed = 0, judged = 0;
        for (String line : Files.readAllLines(Path.of(args[2]).resolve("manifest.tsv"))) {
            String[] entry = line.split("\t", -1);
            if (entry[2].equals("none")) {
                continue;
            }
            judged++;
            File file = Path.of(args[2]).resolve(entry[0] + ".pdf").toFile();
            PDFDocumentValidator validator = new PDFDocumentValidator(new FileDocument(file));
            validator.setPasswordProtection(entry[1].toCharArray());
            validator.setCertificateVerifier(verifier);
            Reports reports = validator.validateDocument(new File(args[0]));
            SimpleReport report = reports.getSimpleReport();
            List<String> signatures = new ArrayList<>();
            boolean ok = true;
            List<String> ids = report.getSignatureIdList();
            for (String id : ids) {
                SignatureWrapper signature = reports.getDiagnosticData().getSignatureById(id);
                var notes = new TreeSet<String>();
                report.getAdESValidationErrors(id).forEach(m -> notes.add("E:" + m.getValue()));
                report.getAdESValidationWarnings(id).forEach(m -> notes.add("W:" + m.getValue()));
                notes.removeIf(note -> note.toLowerCase().contains("revocation"));
                if (!signature.getPdfAnnotationsOverlapConcernedPages().isEmpty()) {
                    notes.add("annotations overlap");
                }
                if (!signature.getPdfVisualDifferenceConcernedPages().isEmpty()) {
                    notes.add("visual difference");
                }
                for (var change : signature.getPdfSignatureOrFormFillChanges()) {
                    notes.add("form: " + change.getAction() + " " + change.getValue());
                }
                for (var change : signature.getPdfAnnotationChanges()) {
                    notes.add("annotation: " + change.getAction() + " " + change.getValue());
                }
                for (var change : signature.getPdfUndefinedChanges()) {
                    notes.add("undefined: " + change.getAction() + " " + change.getValue());
                }
                String level = String.valueOf(report.getSignatureFormat(id)).replace("PAdES-BASELINE-", "");
                boolean last = id.equals(ids.get(ids.size() - 1));
                ok &= !last || report.getIndication(id).toString().equals("TOTAL_PASSED") && level.equals(entry[2])
                        && signature.getTimestampList().stream().allMatch(t -> report.getIndication(t.getId()).toString().equals("PASSED"));
                signatures.add(report.getIndication(id) + " " + level + " " + notes.toString().replaceAll("\\d+", "n"));
            }
            passed += ok && !ids.isEmpty() ? 1 : 0;
            String verdict = (ok && !ids.isEmpty() ? "" : "WRONG LEVEL OR VERDICT ") + String.join("\n    ", signatures);
            groups.computeIfAbsent(verdict, k -> new ArrayList<>()).add(entry[0]);
            try (PDDocument document = Loader.loadPDF(file, entry[1])) {
                var encryption = document.getEncryption();
                String revision = encryption == null ? "not encrypted" : "V" + encryption.getVersion() + " R" + encryption.getRevision();
                revisions.merge((entry[0].startsWith("dss-") ? "DSS's " : "ours ") + revision + (ok ? " passed" : " NOT PASSED"), 1, Integer::sum);
            }
        }
        groups.forEach((verdict, names) -> System.out.println(names.size() + " files\n    " + verdict + "\n    " + (names.size() > 12 ? names.subList(0, 12) + "..." : names)));
        revisions.forEach((revision, count) -> System.out.println(count + " " + revision));
        System.out.println(passed + " of " + judged + " as expected");
        System.exit(0);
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
}
