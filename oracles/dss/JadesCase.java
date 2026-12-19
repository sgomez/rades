import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** A detached or attached payload: its name in `sigD`, its MIME type (`-` for none) and the file with its bytes. */
record JadesPayload(String name, String mimeType, String file) {}

/** A line of `cases.tsv` (`tests/jades/README.md`). */
record JadesCase(String name, String serialization, String level, String packaging, boolean b64, String signer,
        String digest, long time, List<JadesPayload> payload, Map<String, List<String>> options) {
    static final String HEADER = "name\tserialization\tlevel\tpackaging\tb64\tsigner\tdigest\ttime\tpayload\toptions";

    /** The cases of `cases.tsv`, then those of every other `cases-*.tsv` by name. */
    static List<JadesCase> read(Path dir) throws Exception {
        List<JadesCase> cases = new ArrayList<>();
        List<Path> files = new ArrayList<>(List.of(dir.resolve("cases.tsv")));
        try (var others = Files.list(dir)) {
            files.addAll(others.filter(f -> f.getFileName().toString().matches("cases-.*\\.tsv")).sorted().toList());
        }
        for (Path file : files) {
            cases.addAll(readFile(file));
        }
        return cases;
    }

    private static List<JadesCase> readFile(Path file) throws Exception {
        List<JadesCase> cases = new ArrayList<>();
        List<String> lines = Files.readAllLines(file);
        if (lines.isEmpty() || !lines.get(0).equals(HEADER)) {
            throw new IllegalArgumentException(file + " does not start with the header `" + HEADER + "`");
        }
        for (String line : lines.subList(1, lines.size())) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] c = line.split("\t", -1);
            if (c.length != 10) {
                throw new IllegalArgumentException("cases.tsv line has not 10 columns: " + line);
            }
            cases.add(new JadesCase(c[0], c[1], c[2], c[3], Boolean.parseBoolean(c[4]), c[5], c[6], Long.parseLong(c[7]),
                    payload(c[8]), options(c[9])));
        }
        return cases;
    }

    /** `<name>.jws` for a compact JWS of its own, `<name>.json` for any other. */
    String file() {
        return name + (serialization.equals("compact") && base() == null ? ".jws" : ".json");
    }

    String option(String key) {
        List<String> values = options.get(key);
        return values == null ? null : values.get(0);
    }

    boolean has(String key) {
        return options.containsKey(key);
    }

    /** The case whose file this one starts from: the one it co-signs, countersigns or augments. */
    String base() {
        for (String key : List.of("cosign-of", "countersign-of", "augment-of")) {
            if (has(key)) {
                return option(key);
            }
        }
        return null;
    }

    String keyFile() {
        return "signer-" + signer.replaceFirst("-pss$", "") + ".p12";
    }

    boolean pss() {
        return signer.endsWith("-pss");
    }

    boolean detached() {
        return !packaging.equals("attached");
    }

    /** Why DSS cannot build the case as rades did, or null: the oracle limits of `tests/jades/README.md`. */
    String incomparable() {
        if (level.equals("T") != has("augment-of")) {
            return "a B-T is built only by augment-of: DSS writes its own protected header, so its signature value, "
                    + "and the imprint of the time stamp, differ from rades'";
        }
        if (has("cosign-of") && !serialization.equals("general")) {
            return "DSS co-signs only into the general JSON serialization";
        }
        if (has("countersign-of") && serialization.equals("general")) {
            return "DSS refuses a countersignature in the general JSON serialization";
        }
        if (serialization.equals("compact") && (has("cosign-of") || has("augment-of") || options.keySet().stream().anyMatch(
                k -> k.equals("x5c") && !option(k).equals("none") || k.equals("policy-store") || k.equals("etsiu")))) {
            return "DSS writes no unprotected header in a compact JWS";
        }
        return null;
    }

    static List<JadesPayload> payload(String column) {
        List<JadesPayload> payload = new ArrayList<>();
        if (column.equals("-")) {
            return payload;
        }
        for (String item : column.split("\\|")) {
            String[] parts = item.split(":", -1);
            payload.add(new JadesPayload(AsicCase.decode(parts[0]), parts[1], parts[2]));
        }
        return payload;
    }

    static String column(List<JadesPayload> payload) {
        if (payload.isEmpty()) {
            return "-";
        }
        return String.join("|", payload.stream().map(p -> AsicCase.encode(p.name()) + ":" + p.mimeType() + ":" + p.file())
                .toList());
    }

    private static Map<String, List<String>> options(String column) {
        Map<String, List<String>> options = new LinkedHashMap<>();
        if (column.equals("-")) {
            return options;
        }
        for (String option : column.split(",")) {
            String[] kv = option.split("=", 2);
            options.computeIfAbsent(kv[0], k -> new ArrayList<>()).add(kv.length == 2 ? kv[1] : "");
        }
        return options;
    }
}
