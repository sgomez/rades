//DEPS eu.europa.ec.joinup.sd-dss:dss-validation:6.5.1
//SOURCES DssChanges.java

import eu.europa.esig.dss.detailedreport.DetailedReport;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SubIndication;
import eu.europa.esig.dss.enumerations.TimestampType;
import eu.europa.esig.dss.enumerations.ValidationLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.pades.validation.PDFDocumentValidator;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.revocation.crl.ExternalResourcesCRLSource;
import eu.europa.esig.dss.spi.x509.revocation.ocsp.ExternalResourcesOCSPSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import eu.europa.esig.dss.xades.validation.XMLDocumentValidator;
import java.io.File;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** What DSS says of a file at a fixed time, by the process for signatures with long-term validation data (EN 319 102-1 §5.5). */
record DssVerdict(List<String> outcomes, List<Processes> processes, String detail, List<String> commitments, String contentTimeStamp,
        Map<String, List<String>> timeStamps, Map<String, String> warnings, Map<String, String> changes) {
    /** The messages of what later revisions do to a signature, by the name of their constraint in `policy.xml`. */
    private static final Map<String, String> PDF_WARNINGS = Map.of(
            "BBB_FC_ISVADMDPD_ANS", "DocMDP",
            "BBB_FC_ISVAFMDPD_ANS", "FieldMDP",
            "BBB_FC_ISVASFLD_ANS", "SigFieldLock",
            "BBB_FC_DSCNUOM_ANS", "UndefinedChanges",
            "BBB_FC_DBTOOST_ANS", "ByteRangeCollision",
            "BBB_FC_IAOD_ANS", "PdfAnnotationOverlap",
            "BBB_FC_IVDBSFR_ANS", "PdfVisualDifference");

    /** The verdict of a signature by the long-term process and by the basic one (§5.3), named as the simple report names them. */
    record Processes(String longTerm, String basic) {
        boolean differ() {
            return !longTerm.equals(basic);
        }
    }

    /** Judges with `revocationData`, CRLs (`.crl`) and OCSP responses (`.ocsp`), as if the document carried it. */
    static DssVerdict of(File signature, String password, List<DSSDocument> content, File policy,
            CommonCertificateVerifier verifier, Instant time, List<File> revocationData) {
        FileDocument document = new FileDocument(signature);
        // DSS recognizes XML by its first bytes, which in UTF-16 it does not.
        SignedDocumentValidator validator = signature.getName().endsWith(".xml")
                ? new XMLDocumentValidator(document) : SignedDocumentValidator.fromDocument(document);
        prepare(validator, verifier, time, revocationData);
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
        return new DssVerdict(
                ids.stream().map(id -> indication(report, id) + " " + level(reports, id)).sorted().toList(),
                ids.stream().map(id -> new Processes(indication(report, id), basic(reports.getDetailedReport(), id))).toList(),
                String.join("; ", details), commitments, contentTimeStamp, timeStamps, warnings(reports),
                DssChanges.found(reports.getDiagnosticData()));
    }

    /** Makes `validator` judge at `time`, with `revocationData` as if the document carried it. */
    static void prepare(SignedDocumentValidator validator, CommonCertificateVerifier verifier, Instant time,
            List<File> revocationData) {
        validator.setCertificateVerifier(verifier);
        validator.setValidationTime(Date.from(time));
        validator.setValidationLevel(ValidationLevel.LONG_TERM_DATA);
        // As online sources, DSS would judge one item per certificate and check its issuer by the system's clock.
        validator.setValidationContextExecutor(context -> {
            context.addDocumentCRLSource(new ExternalResourcesCRLSource(documents(revocationData, ".crl")));
            context.addDocumentOCSPSource(new ExternalResourcesOCSPSource(documents(revocationData, ".ocsp")));
            context.validate();
        });
    }

    private static DSSDocument[] documents(List<File> files, String extension) {
        return files.stream().filter(file -> file.getName().endsWith(extension)).map(FileDocument::new)
                .toArray(DSSDocument[]::new);
    }

    private static String basic(DetailedReport report, String id) {
        Indication indication = report.getBasicValidationIndication(id);
        SubIndication sub = report.getBasicValidationSubIndication(id);
        String name = switch (indication) {
            case PASSED -> "TOTAL_PASSED";
            case FAILED -> "TOTAL_FAILED";
            default -> indication.toString();
        };
        return name + (sub == null ? "" : ":" + sub);
    }

    /** `INDICATION`, with `:SUB_INDICATION` when DSS gives one. */
    private static String indication(SimpleReport report, String id) {
        SubIndication sub = report.getSubIndication(id);
        return report.getIndication(id) + (sub == null ? "" : ":" + sub);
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

    static String sorted(Stream<String> names) {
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
}
