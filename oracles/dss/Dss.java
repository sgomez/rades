///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS eu.europa.ec.joinup.sd-dss:dss-asic-cades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-asic-xades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-cades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-jades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-pades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-xades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-pades-pdfbox:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-validation:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-policy-jaxb:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-crl-parser-stream:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-cms-object:6.5.1
//DEPS org.slf4j:slf4j-nop:2.0.17
//SOURCES DssChanges.java

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.enumerations.TimestampType;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.DigestDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.pades.validation.PDFDocumentValidator;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonCertificateSource;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import eu.europa.esig.dss.xades.validation.XMLDocumentValidator;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

/** Validates every signature in a manifest with DSS and fails on any verdict the manifest does not expect. */
public class Dss {
    /** The messages of what later revisions do to a signature, by the name of their constraint in `policy.xml`. */
    private static final Map<String, String> PDF_WARNINGS = Map.of(
            "BBB_FC_ISVADMDPD_ANS", "DocMDP",
            "BBB_FC_ISVAFMDPD_ANS", "FieldMDP",
            "BBB_FC_ISVASFLD_ANS", "SigFieldLock",
            "BBB_FC_DSCNUOM_ANS", "UndefinedChanges",
            "BBB_FC_DBTOOST_ANS", "ByteRangeCollision",
            "BBB_FC_IAOD_ANS", "PdfAnnotationOverlap",
            "BBB_FC_IVDBSFR_ANS", "PdfVisualDifference");

    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("usage: Dss <policy> <trusted root> <intermediate CA> <signature directory>...");
            System.exit(2);
        }
        List<Path> dirs = Stream.of(args).skip(3).map(Path::of).toList();
        if (judge(new File(args[0]), Path.of(args[1]), Path.of(args[2]), dirs) > 0) {
            System.exit(1);
        }
    }

    /** Checks every manifest of `dirs`, printing a line per signature; the number of signatures DSS disagrees on. */
    static int judge(File policy, Path root, Path intermediate, List<Path> dirs) throws Exception {
        CommonCertificateVerifier verifier = offlineVerifier(root, intermediate);
        List<String> mismatches = new ArrayList<>();
        int checked = 0;
        int read = 0;
        int stamped = 0;
        int tokens = 0;
        for (Path dir : dirs) {
            List<String> lines = manifest(dir);
            Map<String, String> commitments = new HashMap<>();
            Map<String, int[]> signers = new HashMap<>();
            Map<String, Map<String, String>> changes = DssChanges.expected(lines);
            Map<String, String> contentTimeStamps = new HashMap<>();
            Map<String, Map<String, String>> warnings = new HashMap<>();
            Map<String, String> passwords = new HashMap<>();
            Map<String, Map<String, List<String>>> timeStamps = new HashMap<>();
            for (String line : lines) {
                if (line.startsWith("#dss-time-stamp ")) {
                    String[] entry = line.trim().split("\\s+");
                    List<String> verdicts = timeStamps.computeIfAbsent(entry[1], file -> new TreeMap<>())
                            .computeIfAbsent(entry[2], type -> new ArrayList<>());
                    if (!entry[3].equals("absent")) {
                        verdicts.add(entry[3]);
                    }
                } else if (line.startsWith("#dss-warnings ")) {
                    String[] entry = line.trim().split("\\s+", 4);
                    warnings.computeIfAbsent(entry[1], file -> new TreeMap<>()).put(entry[3], sorted(Stream.of(entry[2].split(","))));
                } else if (line.startsWith("#password ")) {
                    String[] entry = line.trim().split("\\s+");
                    passwords.put(entry[1], entry[2]);
                } else if (line.startsWith("#dss-commitment ")) {
                    String[] entry = line.trim().split("\\s+");
                    commitments.put(entry[1], entry[2]);
                } else if (line.startsWith("#dss-content-time-stamp ")) {
                    String[] entry = line.trim().split("\\s+");
                    contentTimeStamps.put(entry[1], entry[2]);
                } else if (line.startsWith("#dss-signatures ")) {
                    String[] entry = line.trim().split("\\s+");
                    signers.put(entry[1], new int[] {Integer.parseInt(entry[2]), Integer.parseInt(entry[3])});
                }
            }
            for (String line : lines) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                String[] entry = line.trim().split("\\s+");
                if (entry.length != 3 && entry.length != 4) {
                    throw new IllegalArgumentException("manifest line is not `file indication level [content]`: " + line);
                }
                Path signature = dir.resolve(entry[0]);
                List<DSSDocument> content = new ArrayList<>();
                if (entry.length == 4) {
                    for (String column : entry[3].split(",")) {
                        content.add(detachedContent(dir, column));
                    }
                }
                if (lines.contains("#dss-refuses " + entry[0])) {
                    try {
                        verdict(signature.toFile(), null, content, policy, verifier);
                        mismatches.add(signature.toString());
                    } catch (IllegalArgumentException e) {
                        System.out.println("ok       " + signature + ": refused, " + e.getMessage());
                    }
                    continue;
                }
                Verdict verdict = verdict(signature.toFile(), passwords.get(entry[0]), content, policy, verifier);
                int[] counts = signers.get(entry[0]);
                if (counts != null && entry[1].contains(":")) {
                    throw new IllegalArgumentException("a `#dss-signatures` file takes no sub-indication: " + line);
                }
                List<String> expected = counts == null
                        ? paired(entry[1].split(","), entry[2].split(",")).toList()
                        : Stream.concat(
                                Collections.nCopies(counts[0], "TOTAL_PASSED " + entry[2]).stream(),
                                Collections.nCopies(counts[1], "TOTAL_FAILED " + entry[2]).stream()).toList();
                checked++;
                String commitment = commitments.get(entry[0]);
                if (commitment != null) {
                    read++;
                    if (!verdict.commitments().containsAll(List.of(commitment.split(",")))) {
                        System.out.println("MISMATCH " + signature + ": DSS reads the commitment types "
                                + verdict.commitments() + ", expected " + commitment);
                        mismatches.add(signature.toString());
                    }
                }
                String contentTimeStamp = contentTimeStamps.get(entry[0]);
                if (contentTimeStamp != null) {
                    stamped++;
                    if (!verdict.contentTimeStamp().equals(contentTimeStamp)) {
                        System.out.println("MISMATCH " + signature + ": DSS finds the content time stamp "
                                + verdict.contentTimeStamp() + ", expected " + contentTimeStamp);
                        mismatches.add(signature.toString());
                    }
                }
                for (var stamps : timeStamps.getOrDefault(entry[0], Map.of()).entrySet()) {
                    tokens += stamps.getValue().size();
                    List<String> found = verdict.timeStamps().getOrDefault(stamps.getKey(), List.of());
                    if (!matches(stamps.getValue(), found)) {
                        System.out.println("MISMATCH " + signature + ": DSS finds " + stamps.getKey() + " " + found
                                + ", expected " + stamps.getValue());
                        mismatches.add(signature.toString());
                    }
                }
                timeStamps.remove(entry[0]);
                Map<String, String> warned = warnings.getOrDefault(entry[0], Map.of());
                if (!verdict.warnings().equals(warned)) {
                    System.out.println("MISMATCH " + signature + ": DSS warns of " + verdict.warnings() + ", expected " + warned);
                    mismatches.add(signature.toString());
                }
                Map<String, String> changed = changes.getOrDefault(entry[0], Map.of());
                changes.remove(entry[0]);
                if (!DssChanges.agree(signature, changed, verdict.changes())) {
                    mismatches.add(signature.toString());
                }
                String outcome = String.join(", ", verdict.outcomes());
                if (matches(expected, verdict.outcomes())) {
                    System.out.println("ok       " + signature + ": " + outcome);
                } else {
                    System.out.println("MISMATCH " + signature + ": expected " + String.join(", ", expected) + ", got " + outcome
                            + " (" + verdict.detail() + ")");
                    mismatches.add(signature.toString());
                }
            }
            if (!timeStamps.isEmpty()) {
                throw new IllegalArgumentException("`#dss-time-stamp` names no signature of " + dir + ": " + timeStamps.keySet());
            }
            if (!changes.isEmpty()) {
                throw new IllegalArgumentException("`#dss-changes` names no signature of " + dir + ": " + changes.keySet());
            }
        }
        if (!mismatches.isEmpty()) {
            System.err.println("DSS disagrees with the manifest on: " + String.join(", ", mismatches));
            return mismatches.size();
        }
        System.out.println("DSS agrees with the manifest on " + checked + " signatures, on the commitment type of " + read
                + ", on the content time stamp of " + stamped + " and on " + tokens + " time stamps");
        return 0;
    }

    static CommonCertificateVerifier offlineVerifier(Path root, Path intermediate) {
        CommonTrustedCertificateSource trusted = new CommonTrustedCertificateSource();
        trusted.addCertificate(DSSUtils.loadCertificate(root.toFile()));
        // Signatures that embed only the signer certificate need the intermediate to build the chain.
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

    /** A plain file, or `digest:<algorithm>:<file>` for a DigestDocument of that file's digest; a list of them is comma-separated. */
    private static DSSDocument detachedContent(Path dir, String column) throws Exception {
        if (!column.startsWith("digest:")) {
            return new FileDocument(dir.resolve(column).toFile());
        }
        String[] parts = column.split(":", 3);
        DigestAlgorithm algorithm = DigestAlgorithm.forName(parts[1].replace("-", ""));
        FileDocument file = new FileDocument(dir.resolve(parts[2]).toFile());
        DigestDocument document = new DigestDocument(algorithm, file.getDigestValue(algorithm));
        document.setName(file.getName());
        return document;
    }

    private record Verdict(List<String> outcomes, String detail, List<String> commitments, String contentTimeStamp,
            Map<String, List<String>> timeStamps, Map<String, String> warnings,
            Map<String, String> changes) {}

    private static Verdict verdict(File signature, String password, List<DSSDocument> content, File policy,
            CommonCertificateVerifier verifier) {
        FileDocument document = new FileDocument(signature);
        // DSS recognizes XML by its first bytes, which in UTF-16 it does not.
        SignedDocumentValidator validator = signature.getName().endsWith(".xml")
                ? new XMLDocumentValidator(document) : SignedDocumentValidator.fromDocument(document);
        validator.setCertificateVerifier(verifier);
        if (password != null) {
            ((PDFDocumentValidator) validator).setPasswordProtection(password.toCharArray());
        }
        if (!content.isEmpty()) {
            validator.setDetachedContents(content);
        }
        Reports reports = validator.validateDocument(policy);
        SimpleReport report = reports.getSimpleReport();
        List<String> ids = report.getSignatureIdList();
        List<String> details = ids.stream().map(id -> report.getSubIndication(id) + ": "
                + report.getAdESValidationErrors(id).stream().map(m -> m.getValue()).toList()).toList();
        List<String> commitments = ids.stream()
                .flatMap(id -> reports.getDiagnosticData().getSignatureById(id).getCommitmentTypeIndications().stream())
                .map(c -> c.getIdentifier()).toList();
        List<Boolean> intact = ids.stream()
                .flatMap(id -> reports.getDiagnosticData().getSignatureById(id).getTimestampList().stream())
                .filter(t -> t.getType().isContentTimestamp())
                .map(t -> t.isMessageImprintDataFound() && t.isMessageImprintDataIntact()).toList();
        String contentTimeStamp = intact.isEmpty() ? "absent" : intact.contains(false) ? "broken" : "intact";
        Map<String, List<String>> timeStamps = reports.getDiagnosticData().getTimestampList().stream()
                .collect(Collectors.groupingBy(t -> t.getType().name(), TreeMap::new, Collectors.mapping(
                        t -> indication(report, t.getId()), Collectors.toList())));
        return new Verdict(
                ids.stream().map(id -> indication(report, id) + " " + level(reports, id)).sorted().toList(),
                String.join("; ", details), commitments, contentTimeStamp, timeStamps, warnings(reports),
                DssChanges.found(reports.getDiagnosticData()));
    }

    /** `INDICATION`, with `:SUB_INDICATION` when DSS gives one. */
    private static String indication(SimpleReport report, String id) {
        SubIndication sub = report.getSubIndication(id);
        return report.getIndication(id) + (sub == null ? "" : ":" + sub);
    }

    /** Whether each expected verdict takes a distinct found one; without a sub-indication it takes any. */
    private static boolean matches(List<String> expected, List<String> found) {
        List<String> left = new ArrayList<>(found);
        // Those with a sub-indication first, so that one without never takes their match.
        return expected.size() == found.size() && expected.stream()
                .sorted(Comparator.comparing(verdict -> !verdict.contains(":")))
                .allMatch(verdict -> left.remove(left.stream()
                        .filter(other -> (verdict.contains(":") ? other : other.replaceFirst(":\\S+", "")).equals(verdict))
                        .findFirst().orElse(null)));
    }

    /** The `PDF_WARNINGS` of each signature that has any, by the name of its field. */
    private static Map<String, String> warnings(Reports reports) {
        Map<String, String> warnings = new TreeMap<>();
        for (String id : reports.getSimpleReport().getSignatureIdList()) {
            String names = sorted(reports.getSimpleReport().getAdESValidationWarnings(id).stream()
                    .map(message -> PDF_WARNINGS.get(message.getKey())).filter(Objects::nonNull));
            if (!names.isEmpty()) {
                warnings.put(reports.getDiagnosticData().getSignatureById(id).getFirstFieldName(), names);
            }
        }
        return warnings;
    }

    private static String sorted(Stream<String> names) {
        return String.join(",", names.distinct().sorted().toList());
    }

    /** DSS names the level from the attributes alone, so a B-T whose time stamps do not all pass counts as a B-B. */
    static String level(Reports reports, String id) {
        SignatureLevel level = reports.getSimpleReport().getSignatureFormat(id);
        boolean stamped = reports.getDiagnosticData().getSignatureById(id).getTimestampList().stream()
                .filter(t -> t.getType() == TimestampType.SIGNATURE_TIMESTAMP)
                .allMatch(t -> reports.getSimpleReport().getIndication(t.getId()) == Indication.PASSED);
        if (stamped) {
            return level.toString();
        }
        return switch (level) {
            case CAdES_BASELINE_T -> SignatureLevel.CAdES_BASELINE_B.toString();
            case PAdES_BASELINE_T -> SignatureLevel.PAdES_BASELINE_B.toString();
            case XAdES_BASELINE_T -> SignatureLevel.XAdES_BASELINE_B.toString();
            case JAdES_BASELINE_T -> SignatureLevel.JAdES_BASELINE_B.toString();
            default -> level.toString();
        };
    }

    /** One verdict for each level; a single indication goes with all of them, or each level has its own. */
    private static Stream<String> paired(String[] indications, String[] levels) {
        return IntStream.range(0, levels.length)
                .mapToObj(i -> indications[indications.length == 1 ? 0 : i] + " " + levels[i]);
    }

    /** The lines of every `manifest*.tsv` of `dir`. */
    private static List<String> manifest(Path dir) throws java.io.IOException {
        List<String> lines = new ArrayList<>();
        try (var files = Files.list(dir)) {
            for (Path file : files.filter(f -> f.getFileName().toString().matches("manifest.*\\.tsv")).sorted().toList()) {
                lines.addAll(Files.readAllLines(file));
            }
        }
        return lines;
    }
}
