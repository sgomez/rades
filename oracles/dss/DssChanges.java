import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.PDFRevisionWrapper;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.diagnostic.TimestampWrapper;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

/** The `#dss-changes` lines: the kinds of change DSS sees after each signature and document time stamp of a PDF. */
class DssChanges {
    private static final String PREFIX = "#dss-changes ";

    /** The `kind[,kind]` the manifest expects of each field, by file. */
    static Map<String, Map<String, String>> expected(List<String> manifest) {
        Map<String, Map<String, String>> changes = new HashMap<>();
        for (String line : manifest) {
            if (line.startsWith(PREFIX)) {
                String[] entry = line.trim().split("\\s+", 4);
                String kinds = String.join(",", new TreeSet<>(List.of(entry[2].split(","))));
                changes.computeIfAbsent(entry[1], file -> new TreeMap<>()).put(entry[3], kinds);
            }
        }
        return changes;
    }

    /** The kinds DSS sees of each field with any. */
    static Map<String, String> found(DiagnosticData data) {
        Map<String, TreeSet<String>> kinds = new TreeMap<>();
        Stream.concat(data.getSignatures().stream().map(SignatureWrapper::getPDFRevision),
                        data.getTimestampList().stream().map(TimestampWrapper::getPDFRevision))
                .filter(Objects::nonNull)
                .forEach(revision -> add(kinds, revision));
        Map<String, String> changes = new TreeMap<>();
        kinds.forEach((field, of) -> changes.put(field, String.join(",", of)));
        return changes;
    }

    private static void add(Map<String, TreeSet<String>> kinds, PDFRevisionWrapper revision) {
        Map<String, List<?>> byKind = Map.of(
                "extension", revision.getPdfExtensionChanges(),
                "form", revision.getPdfSignatureOrFormFillChanges(),
                "annotation", revision.getPdfAnnotationChanges(),
                "undefined", revision.getPdfUndefinedChanges(),
                "pages", revision.getPdfPageDifferenceConcernedPages());
        byKind.forEach((kind, changes) -> {
            if (!changes.isEmpty()) {
                kinds.computeIfAbsent(revision.getFirstFieldName(), field -> new TreeSet<>()).add(kind);
            }
        });
    }

    /** Whether both say the same of every field, printing each that differs. */
    static boolean agree(Path file, Map<String, String> expected, Map<String, String> found) {
        TreeSet<String> fields = new TreeSet<>(expected.keySet());
        fields.addAll(found.keySet());
        boolean agree = true;
        for (String field : fields) {
            if (!Objects.equals(expected.get(field), found.get(field))) {
                System.out.println("MISMATCH " + file + ", field " + field + ": DSS sees the changes " + found.get(field)
                        + ", expected " + expected.get(field));
                agree = false;
            }
        }
        return agree;
    }
}
