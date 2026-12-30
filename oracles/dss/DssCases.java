//SOURCES DssVerdict.java

import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

/** The `cases.tsv` of a directory with no manifest: a signature judged with revocation data at a time, as `oracles/README.md` says. */
class DssCases {
    private static final String FILE = "cases.tsv";
    private static final String NONE = "-";

    private record Case(String name, File signature, List<File> revocationData, Instant time, String longTerm, String basic,
            List<String> tokens) {
        static Case of(Path dir, String line) {
            String[] entry = line.trim().split("\\s+");
            if (entry.length != 7) {
                throw new IllegalArgumentException(
                        "case is not `case signature revocation-data time long-term basic tokens`: " + line);
            }
            List<File> data = list(entry[2]).stream().map(file -> dir.resolve(file).toFile()).toList();
            for (File file : data) {
                if (!file.isFile() || !file.getName().matches(".*\\.(crl|ocsp)")) {
                    throw new IllegalArgumentException("not a `.crl` or `.ocsp` file: " + file);
                }
            }
            return new Case(entry[0], dir.resolve(entry[1]).toFile(), data, Instant.parse(entry[3]), entry[4],
                    entry[5].equals(NONE) ? entry[4] : entry[5], list(entry[6]));
        }

        private static List<String> list(String column) {
            return column.equals(NONE) ? List.of() : List.of(column.split(","));
        }
    }

    /** Checks each case of `dir`, printing a line for it; the names of those DSS disagrees on go to `mismatches`. */
    static int judge(File policy, CommonCertificateVerifier verifier, Path dir, List<String> mismatches) throws Exception {
        List<Case> cases = Files.readAllLines(dir.resolve(FILE)).stream().filter(line -> !line.isBlank() && !line.startsWith("#"))
                .map(line -> Case.of(dir, line)).toList();
        for (Case expected : cases) {
            String name = dir.resolve(expected.name()).toString();
            DssVerdict verdict = DssVerdict.of(expected.signature(), null, List.of(), policy, verifier, expected.time(),
                    expected.revocationData());
            List<String> wrong = new ArrayList<>();
            compare(wrong, "long-term", List.of(expected.longTerm()),
                    verdict.processes().stream().map(DssVerdict.Processes::longTerm));
            compare(wrong, "basic", List.of(expected.basic()), verdict.processes().stream().map(DssVerdict.Processes::basic));
            compare(wrong, "tokens", expected.tokens(), verdict.timeStamps().values().stream().flatMap(List::stream));
            if (wrong.isEmpty()) {
                System.out.println("ok       " + name + ": " + expected.longTerm());
            } else {
                System.out.println("MISMATCH " + name + ": " + String.join("; ", wrong) + " (" + verdict.detail() + ")");
                mismatches.add(name);
            }
        }
        return cases.size();
    }

    private static void compare(List<String> wrong, String what, List<String> expected, Stream<String> found) {
        List<String> verdicts = found.sorted().toList();
        if (!verdicts.equals(expected.stream().sorted().toList())) {
            wrong.add(what + " expected " + expected + ", got " + verdicts);
        }
    }
}
