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
//SOURCES DssCases.java
//SOURCES DssChanges.java
//SOURCES DssVerdict.java

import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.DigestDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonCertificateSource;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.IntStream;
import java.util.stream.Stream;

/** Validates every signature in a manifest with DSS and fails on any verdict the manifest does not expect. */
public class Dss {
    /** 2026-12-31T00:00:00Z, the time of `manifest_agreement.rs`: RSA under 3000 bits is a weak algorithm from the next day. */
    static final Instant VALIDATION_TIME = Instant.ofEpochSecond(1_798_675_200L);

    /** The CRLs of the test PKI, beside its root, given with every signature of a manifest. */
    private static final List<String> STANDING_CRLS = List.of("root.crl", "intermediate.crl", "intermediate-ed25519.crl");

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
        int cases = 0;
        for (Path dir : dirs) {
            List<String> lines = manifest(dir);
            if (lines.isEmpty()) {
                cases += DssCases.judge(policy, verifier, dir, mismatches);
                continue;
            }
            List<File> standing = standingCrls(root);
            Map<String, List<File>> crls = new HashMap<>();
            Map<String, List<String>> basics = new HashMap<>();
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
                    warnings.computeIfAbsent(entry[1], file -> new TreeMap<>()).put(entry[3], DssVerdict.sorted(Stream.of(entry[2].split(","))));
                } else if (line.startsWith("#dss-basic ")) {
                    String[] entry = line.trim().split("\\s+");
                    basics.put(entry[1], Stream.of(entry[2].split(",")).sorted().toList());
                } else if (line.startsWith("#revocation-data ")) {
                    String[] entry = line.trim().split("\\s+");
                    crls.put(entry[1], Stream.of(entry[2].split(",")).map(file -> dir.resolve(file).toFile()).toList());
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
                        DssVerdict.of(signature.toFile(), null, content, policy, verifier, VALIDATION_TIME, standing);
                        mismatches.add(signature.toString());
                    } catch (IllegalArgumentException e) {
                        System.out.println("ok       " + signature + ": refused, " + e.getMessage());
                    }
                    continue;
                }
                List<File> revocationData = Stream.concat(standing.stream(),
                        crls.getOrDefault(entry[0], List.of()).stream()).toList();
                crls.remove(entry[0]);
                DssVerdict verdict = DssVerdict.of(signature.toFile(), passwords.get(entry[0]), content, policy, verifier,
                        VALIDATION_TIME, revocationData);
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
                List<String> differing = verdict.processes().stream().filter(DssVerdict.Processes::differ)
                        .map(DssVerdict.Processes::basic).sorted().toList();
                List<String> basic = basics.getOrDefault(entry[0], List.of());
                basics.remove(entry[0]);
                if (!differing.equals(basic)) {
                    System.out.println("MISMATCH " + signature + ": the basic process of DSS differs with " + differing
                            + ", expected " + basic);
                    mismatches.add(signature.toString());
                }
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
            if (!crls.isEmpty()) {
                throw new IllegalArgumentException("`#revocation-data` names no signature of " + dir + ": " + crls.keySet());
            }
            if (!basics.isEmpty()) {
                throw new IllegalArgumentException("`#dss-basic` names no signature of " + dir + ": " + basics.keySet());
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
        System.out.println("DSS agrees with the manifest on " + checked + " signatures and " + cases + " cases, on the commitment type of " + read
                + ", on the content time stamp of " + stamped + " and on " + tokens + " time stamps");
        return 0;
    }

    static List<File> standingCrls(Path root) {
        return STANDING_CRLS.stream().map(name -> root.resolveSibling(name).toFile()).toList();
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
