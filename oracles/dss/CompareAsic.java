///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS eu.europa.ec.joinup.sd-dss:dss-asic-cades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-asic-xades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-cades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-pades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-xades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-validation:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-policy-jaxb:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-token:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-crl-parser-stream:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-cms-object:6.5.1
//DEPS org.slf4j:slf4j-nop:2.0.17
//SOURCES AsicCase.java
//SOURCES AsicFields.java
//SOURCES AsicSigner.java
//SOURCES AsicSelftest.java
//SOURCES Dss.java
//SOURCES Fields.java
//SOURCES XadesFields.java

import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** The DSS oracle of the ASiC trial (`examples/asic-trial.md`): generate, validate, compare and selftest. */
public class CompareAsic {
    /** A regular expression over `<case>: <field>`, to the reason rades and DSS may differ there. */
    static final Map<String, String> EXPECTED = Map.ofEntries(
            Map.entry(".*: signature file names",
                    "EN 319 162-1 takes any META-INF/*signatures*.xml: rades names them signatures.xml, signatures1.xml, "
                            + "...; DSS signatures001.xml, ..."),
            Map.entry("([a-z]+-)*e-.*: entries",
                    "rades writes manifest.xml with the data objects, before the signature file it adds; DSS after. "
                            + "EN 319 162-1 orders only mimetype; a missing or extra entry still differs in its method"),
            Map.entry(".*: .* xml declaration",
                    "DSS's serializer writes standalone=\"no\"; the declaration is outside every signed octet"),
            Map.entry(".*: .*/xades:IssuerSerialV2\\[\\d+\\].*", "EN 319 132-1 says IssuerSerialV2 should not be present"),
            Map.entry(".*: .*/xades:CommitmentTypeId\\[\\d+\\]/xades:Description\\[\\d+\\].*",
                    "rades writes the commitment type's URI only"),
            Map.entry("(s-xades-non-ascii|e-xades-names|e-xades-attributes|co-e-xades-names|add-e-xades-two|dss-e-two-co"
                    + "|dss-e-one-add): .*/ds:SignedInfo\\[1\\]/ds:Reference\\[\\d+\\]",
                    "rades percent-encodes the UTF-8 octets of a non-ASCII name, as a URI (RFC 3986) needs; DSS leaves "
                            + "them as they are, an IRI. Both name the same entry; the digests are compared apart"),
            Map.entry("(add-e-xades.*|dss-e-one-add): META-INF/manifest.xml .*/\\{[^}]*\\}file-entry\\[\\d+\\]",
                    "DSS co-signs a container given new data objects without listing them in manifest.xml; rades "
                            + "lists them, as ODF asks of every file in the package"),
            Map.entry("add-e-xades-two: .*/xades:DataObjectFormat\\[5\\]/xades:MimeType\\[1\\]",
                    "co-signing a container, DSS takes the MIME type from the file extension, application/octet-stream "
                            + "for one it does not know; rades takes the one manifest.xml lists"));

    public static void main(String[] args) throws Exception {
        String usage = "usage: CompareAsic generate <pki> <out> | validate <pki> <policy> <dir> | compare <pki> <dir>"
                + " | selftest <pki> <policy> <dir>";
        if (args.length < 3) {
            System.err.println(usage);
            System.exit(2);
        }
        Path pki = Path.of(args[1]);
        int failures = switch (args[0] + " " + args.length) {
            case "generate 3" -> {
                AsicSelftest.generate(pki, Path.of(args[2]));
                yield 0;
            }
            case "validate 4" -> validate(pki, Path.of(args[2]), Path.of(args[3]));
            case "compare 3" -> compare(pki, Path.of(args[2]));
            case "selftest 4" -> AsicSelftest.run(pki, Path.of(args[2]), Path.of(args[3]));
            default -> {
                System.err.println(usage);
                yield -1;
            }
        };
        if (failures != 0) {
            System.exit(failures < 0 ? 2 : 1);
        }
    }

    private record Expected(Path file, String format, String level, int signatures) {}

    /**
     * Validates every container of `cases.tsv`, and of `foreign/foreign.tsv` if there is one, and prints a line per
     * file and the total; the number of containers DSS does not pass as expected.
     */
    static int validate(Path pki, Path policy, Path dir) throws Exception {
        List<Expected> expected = new ArrayList<>();
        Path foreign = dir.resolve("foreign").resolve("foreign.tsv");
        if (Files.exists(foreign)) {
            List<String> lines = Files.readAllLines(foreign);
            for (String line : lines.subList(1, lines.size())) {
                String[] c = line.split("\t");
                expected.add(new Expected(foreign.resolveSibling(c[0]), c[2], "B", 1));
            }
        }
        Map<String, Integer> signatures = new HashMap<>();
        for (AsicCase c : AsicCase.read(dir)) {
            Path start = c.start(dir);
            int before = start == null ? 0 : c.option("foreign") != null ? 1 : signatures.get(start.getFileName().toString());
            int count = before + (c.augments() ? 0 : 1);
            signatures.put(c.file(), count);
            expected.add(new Expected(dir.resolve(c.file()), c.format(), c.level(), count));
        }
        CommonCertificateVerifier verifier = Dss.offlineVerifier(pki.resolve("root.crt"), pki.resolve("intermediate.crt"));
        int failed = 0;
        for (Expected e : expected) {
            SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(new FileDocument(e.file().toFile()));
            validator.setCertificateVerifier(verifier);
            Reports reports = validator.validateDocument(policy.toFile());
            SimpleReport report = reports.getSimpleReport();
            String type = String.valueOf(reports.getDiagnosticData().getContainerType());
            List<String> got = new ArrayList<>(report.getSignatureIdList().stream()
                    .map(id -> report.getIndication(id) + " " + Dss.level(reports, id)).sorted().toList());
            String want = String.join(", ", Collections.nCopies(e.signatures(),
                    "TOTAL_PASSED " + e.format() + "-BASELINE-" + e.level()));
            String wantType = e.file().toString().endsWith(".asics") ? "ASiC-S" : "ASiC-E";
            String outcome = type + ": " + String.join(", ", got);
            if (outcome.equals(wantType + ": " + want)) {
                System.out.println("ok       " + e.file() + ": " + outcome);
            } else {
                failed++;
                String detail = String.join("; ", report.getSignatureIdList().stream()
                        .map(id -> report.getSubIndication(id) + " " + report.getAdESValidationErrors(id).stream()
                                .map(m -> m.getValue()).toList()).toList());
                System.out.println("MISMATCH " + e.file() + ": expected " + wantType + ": " + want + ", got " + outcome
                        + " (" + detail + ")");
            }
        }
        System.out.println("DSS passes " + (expected.size() - failed) + " of " + expected.size()
                + " containers with every signature at its level");
        return failed;
    }

    /** Builds every case with DSS and compares it with rades' container; the number of unexpected differences. */
    static int compare(Path pki, Path dir) throws Exception {
        int unexpected = 0;
        int alike = 0;
        List<AsicCase> cases = AsicCase.read(dir);
        for (AsicCase c : cases) {
            byte[] rades = Files.readAllBytes(dir.resolve(c.file()));
            AsicFields.Stamps stamps = AsicFields.stamps(rades);
            Path start = c.start(dir);
            var content = start == null ? stamps.content()
                    : stamps.newContent(AsicFields.stamps(Files.readAllBytes(start)));
            byte[] dss;
            try {
                dss = AsicSigner.build(pki, dir, c, AsicSigner.recorded(stamps, content, AsicFields.signedInfoC14n(rades)));
            } catch (Exception | Error e) {
                unexpected++;
                System.out.println("FAILED   " + c.name() + ": DSS cannot build it: " + e);
                continue;
            }
            int differences = AsicFields.compare(c.name(), AsicFields.of(dss), AsicFields.of(rades), EXPECTED);
            unexpected += differences;
            alike += differences == 0 ? 1 : 0;
        }
        System.out.println("rades builds like DSS on " + alike + " of " + cases.size() + " cases, " + unexpected
                + " unexpected differences");
        return unexpected;
    }
}
