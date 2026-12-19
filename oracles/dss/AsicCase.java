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

/** A line of `cases.tsv` (`oracles/README.md`). */
record AsicCase(String name, String form, String format, String level, String signer, String digest, long time,
        List<AsicData> data, Map<String, List<String>> options) {
    static final String HEADER = "name\tform\tformat\tlevel\tsigner\tdigest\ttime\tdata\toptions";

    static List<AsicCase> read(Path dir) throws Exception {
        List<AsicCase> cases = new ArrayList<>();
        List<String> lines = Files.readAllLines(dir.resolve("cases.tsv"));
        for (String line : lines.subList(1, lines.size())) {
            if (line.isBlank() || line.startsWith("#")) {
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

    /** The PKCS#12 file of `tests/pki` the case signs with: `signer` without its `-pss` suffix. */
    String keyFile() {
        return "signer-" + signer.replaceFirst("-pss$", "") + ".p12";
    }

    boolean pss() {
        return signer.endsWith("-pss");
    }

    /** Why DSS cannot build the case as rades did, or null: the oracle limits of `oracles/README.md`. */
    String incomparable(List<AsicCase> cases) {
        if (level.equals("T") && !augments() && !(cades() && signer.equals("rsa"))) {
            return "a B-T built in one step is comparable only for CAdES with RSA PKCS#1 v1.5, whose signature value "
                    + "and so its time stamp are DSS's; build it as B-B and augment-of";
        }
        List<String> signers = signers(cases, this);
        if (cades() && !augments() && signers.subList(1, signers.size()).contains(signer)) {
            return "Fields.java keys a CAdES signer by its certificate's serial number, so one certificate cannot sign "
                    + "twice in one signature.p7s";
        }
        return null;
    }

    /** The signers of the case's container, its own first; a foreign container is signed with `rsa`. */
    private static List<String> signers(List<AsicCase> cases, AsicCase c) {
        List<String> signers = new ArrayList<>();
        if (!c.augments()) {
            signers.add(c.signer());
        }
        if (c.option("foreign") != null) {
            signers.add("rsa");
            return signers;
        }
        String base = c.augments() ? c.option("augment-of") : c.option("cosign-of");
        cases.stream().filter(other -> other.name().equals(base)).findFirst()
                .ifPresent(other -> signers.addAll(signers(cases, other)));
        return signers;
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
