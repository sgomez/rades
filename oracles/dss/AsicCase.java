import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** A data object: its name in the container, its MIME type and the file of the case directory with its bytes. */
record AsicData(String name, String mimeType, String file) {}

/** A line of `cases.tsv` (`examples/asic-trial.md`). */
record AsicCase(String name, String form, String format, String level, String signer, String digest, long time,
        List<AsicData> data, Map<String, List<String>> options) {
    static final String HEADER = "name\tform\tformat\tlevel\tsigner\tdigest\ttime\tdata\toptions";

    static List<AsicCase> read(Path dir) throws Exception {
        List<AsicCase> cases = new ArrayList<>();
        List<String> lines = Files.readAllLines(dir.resolve("cases.tsv"));
        for (String line : lines.subList(1, lines.size())) {
            if (line.isBlank()) {
                continue;
            }
            String[] c = line.split("\t", -1);
            if (c.length != 9) {
                throw new IllegalArgumentException("cases.tsv line has not 9 columns: " + line);
            }
            cases.add(new AsicCase(c[0], c[1], c[2], c[3], c[4], c[5], Long.parseLong(c[6]), data(c[7]), options(c[8])));
        }
        return cases;
    }

    String file() {
        return name + extension(form);
    }

    static String extension(String form) {
        return form.equals("S") ? ".asics" : ".asice";
    }

    boolean cades() {
        return format.equals("CAdES");
    }

    String option(String key) {
        List<String> values = options.get(key);
        return values == null ? null : values.get(0);
    }

    /** Whether the case adds signature time stamps to a container instead of signing. */
    boolean augments() {
        return options.containsKey("augment-of");
    }

    /** The container the case starts from, if any: a foreign one, or the output of an earlier case. */
    Path start(Path dir) {
        if (option("foreign") != null) {
            return dir.resolve("foreign").resolve(option("foreign"));
        }
        String base = augments() ? option("augment-of") : option("cosign-of");
        return base == null ? null : dir.resolve(base + extension(form));
    }

    String line() {
        String opts = options.isEmpty() ? "-" : options.entrySet().stream()
                .flatMap(e -> e.getValue().stream().map(v -> v.isEmpty() ? e.getKey() : e.getKey() + "=" + v))
                .collect(Collectors.joining(","));
        return String.join("\t", name, form, format, level, signer, digest, String.valueOf(time), column(data), opts);
    }

    static List<AsicData> data(String column) {
        List<AsicData> data = new ArrayList<>();
        for (String item : column.split("\\|")) {
            String[] parts = item.split(":", -1);
            data.add(new AsicData(decode(parts[0]), parts[1], parts[2]));
        }
        return data;
    }

    static String column(List<AsicData> data) {
        return data.stream().map(d -> encode(d.name()) + ":" + d.mimeType() + ":" + d.file())
                .collect(Collectors.joining("|"));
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

    static String encode(String name) {
        return name.replace("%", "%25").replace("|", "%7C").replace(":", "%3A").replace("\t", "%09");
    }

    static String decode(String name) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] bytes = name.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < bytes.length; i++) {
            if (bytes[i] == '%' && i + 2 < bytes.length) {
                out.write(Integer.parseInt(new String(bytes, i + 1, 2, StandardCharsets.US_ASCII), 16));
                i += 2;
            } else {
                out.write(bytes[i]);
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }
}
