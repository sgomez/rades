///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS eu.europa.ec.joinup.sd-dss:dss-xades:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-validation:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-policy-jaxb:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-token:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-utils-apache-commons:6.5.1
//DEPS eu.europa.ec.joinup.sd-dss:dss-crl-parser-stream:6.5.1
//DEPS org.slf4j:slf4j-nop:2.0.17
//SOURCES XadesFields.java XadesCases.java XadesSigner.java

import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.enumerations.Indication;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.TimestampType;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonCertificateSource;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import eu.europa.esig.dss.xml.utils.DomUtils;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import org.w3c.dom.Element;

/**
 * `validate <pki> <policy> <dir>`: DSS's verdict on every signature of every case of `<dir>/cases.tsv`.
 * `compare <pki> <dir>`: DSS signs every case the same way and its signature is compared with `<dir>/<name>.xml`.
 * `selftest <pki> <policy> <dir>`: writes into `<dir>` cases DSS signs itself, then runs both modes.
 * The case directory is described in `examples/xades-trial.md`.
 */
public class CompareXades extends XadesSigner {
    /** Field (a regular expression over its name) to the reason rades and DSS may differ in it. */
    // Keyed by a regular expression over "<case>: <field>".
    static final Map<String, String> EXPECTED = Map.of(
            ".*: xml declaration", "DSS serializes the document again and adds standalone; rades keeps the input bytes (ADR-0004)",
            ".*/xades:IssuerSerialV2.*", "EN 319 132-1 says IssuerSerialV2 should not be present",
            ".*/xades:CommitmentTypeId\\[\\d+\\]/xades:Description.*", "rades writes the commitment URI only",
            "(opt-keyinfo|opt-content-ts-keyinfo|opt-all|opt-all-ening|t-int|t-all): .*/(ds:Reference|xades:DataObjectFormat)\\b.*", "rades puts the SignedProperties reference last; DSS the KeyInfo one",
            "(cs-options|cs-nested): .*ds:Reference\\[1\\]/ds:DigestValue.*", "DSS 6.5.1 countersigns with inclusive C14N wrongly under a default namespace: its own countersignature fails its validation",
            "in-xml-attrs-.*: .*ds:DigestValue.*", "Santuario mishandles inherited xml: attributes; rades matches libxml2 and the C14N specs");

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: CompareXades validate <pki> <policy> <dir> | compare <pki> <dir> | selftest <pki> <policy> <dir>");
            System.exit(2);
        }
        Path pki = Path.of(args[1]);
        boolean ok = switch (args[0]) {
            case "validate" -> validate(pki, new File(args[2]), Path.of(args[3]));
            case "compare" -> compare(pki, Path.of(args[2]));
            case "selftest" -> {
                Path dir = Path.of(args[3]);
                makeCases(pki, dir);
                boolean valid = validate(pki, new File(args[2]), dir);
                yield compare(pki, dir) && valid;
            }
            default -> throw new IllegalArgumentException("unknown mode " + args[0]);
        };
        System.exit(ok ? 0 : 1);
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

    static boolean validate(Path pki, File policy, Path dir) throws Exception {
        Map<String, Case> cases = cases(dir);
        int passed = 0;
        int missing = 0;
        for (Case c : cases.values()) {
            Path file = dir.resolve(c.name() + ".xml");
            if (!Files.exists(file)) {
                System.out.println("MISSING  " + file.getFileName());
                missing++;
                continue;
            }
            byte[] signed = Files.readAllBytes(file);
            SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(new FileDocument(file.toFile()));
            validator.setCertificateVerifier(verifier(pki));
            List<Path> detached = detached(dir, cases, c);
            if (!detached.isEmpty()) {
                validator.setDetachedContents(detachedDocuments(detached, signed));
            }
            Reports reports = validator.validateDocument(policy);
            SimpleReport report = reports.getSimpleReport();
            String own = ownId(c, signed, input(dir, c));
            boolean all = !report.getSignatureIdList().isEmpty();
            String ownLevel = "absent";
            for (String id : report.getSignatureIdList()) {
                SignatureWrapper signature = reports.getDiagnosticData().getSignatureById(id);
                String level = level(reports, id);
                System.out.println(String.join("\t", file.getFileName().toString(), signature.getDAIdentifier(),
                        String.valueOf(report.getIndication(id)), report.getSubIndication(id) == null ? "-" : report.getSubIndication(id).toString(), level,
                        signature.isCounterSignature() ? "countersignature" : "signature"));
                all &= report.getIndication(id) == Indication.TOTAL_PASSED;
                if (signature.getDAIdentifier() != null && signature.getDAIdentifier().equals(own)) {
                    ownLevel = level;
                }
                if (report.getIndication(id) != Indication.TOTAL_PASSED) {
                    System.out.println("    " + report.getAdESValidationErrors(id).stream().map(m -> m.getValue()).toList());
                }
            }
            String expected = "XAdES-BASELINE-" + c.level();
            if (all && ownLevel.equals(expected)) {
                passed++;
                System.out.println("PASS     " + c.name());
            } else {
                System.out.println("FAIL     " + c.name() + ": " + (all ? "" : "not every signature TOTAL_PASSED; ")
                        + "case signature " + own + " at " + ownLevel + ", expected " + expected);
            }
        }
        int present = cases.size() - missing;
        System.out.println("TOTAL validate: " + passed + " of " + present + " files pass at the expected level"
                + (missing == 0 ? "" : " (" + missing + " missing)"));
        return passed == present;
    }

    /** DSS names the level from the elements alone, so a B-T whose time stamps do not all pass counts as a B-B. */
    static String level(Reports reports, String id) {
        SignatureLevel level = reports.getSimpleReport().getSignatureFormat(id);
        boolean stamped = reports.getDiagnosticData().getSignatureById(id).getTimestampList().stream()
                .filter(t -> t.getType() == TimestampType.SIGNATURE_TIMESTAMP)
                .allMatch(t -> reports.getSimpleReport().getIndication(t.getId()) == Indication.PASSED);
        return stamped || level != SignatureLevel.XAdES_BASELINE_T ? String.valueOf(level) : "XAdES-BASELINE-B";
    }

    /** The `Id` of the signature the case made: the new one, or the last top-level one it augments. */
    static String ownId(Case c, byte[] signed, byte[] input) {
        List<Element> own = caseSignatures(c, DomUtils.buildDOM(signed), input);
        return own.isEmpty() ? null : own.get(own.size() - 1).getAttribute("Id");
    }

    static boolean compare(Path pki, Path dir) throws Exception {
        Map<String, Case> cases = cases(dir);
        TSPSource tsa = tsa(pki);
        int same = 0;
        int unexpected = 0;
        Map<String, Integer> totals = new TreeMap<>();
        Path out = dir.resolve("dss");
        Files.createDirectories(out);
        for (Case c : cases.values()) {
            Path ours = dir.resolve(c.name() + ".xml");
            byte[] theirs;
            try {
                theirs = sign(pki, dir, cases, c, "dss", tsa);
            } catch (NotComparable e) {
                System.out.println("NOT COMPARABLE " + c.name() + ": " + e.getMessage());
                totals.merge("not comparable", 1, Integer::sum);
                continue;
            } catch (Exception e) {
                System.out.println("DSS REFUSES " + c.name() + ": " + e);
                totals.merge("dss refuses", 1, Integer::sum);
                continue;
            }
            Files.write(out.resolve(c.name() + ".xml"), theirs);
            if (!Files.exists(ours)) {
                System.out.println("MISSING  " + c.name() + ": no " + ours.getFileName());
                totals.merge("rades file missing", 1, Integer::sum);
                continue;
            }
            byte[] input = input(dir, c);
            Map<String, String> dss = fields(c, theirs, input);
            Map<String, String> rades = fields(c, Files.readAllBytes(ours), input);
            TreeSet<String> names = new TreeSet<>(dss.keySet());
            names.addAll(rades.keySet());
            int differences = 0;
            for (String field : names) {
                String a = dss.getOrDefault(field, "absent");
                String b = rades.getOrDefault(field, "absent");
                if (a.equals(b)) {
                    continue;
                }
                String reason = EXPECTED.entrySet().stream().filter(e -> (c.name() + ": " + field).matches(e.getKey()))
                        .map(Map.Entry::getValue).findFirst().orElse(null);
                if (reason != null) {
                    System.out.println("EXPECTED " + c.name() + ": " + field + " (" + reason + ")");
                    continue;
                }
                differences++;
                System.out.println("DIFFERS  " + c.name() + ": " + field + "\n    DSS   " + a + "\n    rades " + b);
            }
            unexpected += differences;
            if (differences == 0) {
                same++;
                System.out.println("ok       " + c.name() + ": " + names.size() + " fields");
            }
            totals.merge(differences == 0 ? "same" : "differ", 1, Integer::sum);
        }
        totals.forEach((k, v) -> System.out.println("  " + k + ": " + v));
        int comparable = cases.size() - totals.getOrDefault("not comparable", 0);
        System.out.println("TOTAL compare: " + same + " of " + comparable + " comparable cases with no difference");
        return unexpected == 0 && same == comparable;
    }

}
