import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import org.jose4j.json.JsonUtil;

/**
 * The fields of a JWS, decoded: its serialization and members, the payload as it stands, and for every signature each
 * protected and unprotected header member and each `etsiU` component, a countersignature's fields under its own; the
 * signature values are left out. Member order and whitespace are not fields.
 */
class JadesFields {
    /** Whether `compare` prints nothing: the self-test's mutations differ on purpose. */
    static boolean quiet;

    static Map<String, String> of(byte[] bytes) throws Exception {
        Map<String, String> fields = new TreeMap<>();
        String text = new String(bytes, StandardCharsets.UTF_8).replaceFirst("[\r\n]+$", "");
        jws("", text.startsWith("{") ? JsonUtil.parseJson(text) : text, fields);
        return fields;
    }

    /** The fields of a JWS, compact (a string) or JSON (a map), each key after `prefix`. */
    @SuppressWarnings("unchecked")
    private static void jws(String prefix, Object jws, Map<String, String> fields) throws Exception {
        if (jws instanceof String compact) {
            String[] parts = compact.split("\\.", -1);
            fields.put(prefix + "serialization", "compact" + (parts.length == 3 ? "" : " of " + parts.length + " parts"));
            fields.put(prefix + "payload", parts.length > 1 && !parts[1].isEmpty() ? parts[1] : "absent");
            signature(prefix + "#1 ", Map.of("protected", parts[0]), fields);
            return;
        }
        Map<String, Object> json = (Map<String, Object>) jws;
        fields.put(prefix + "members", new TreeSet<>(json.keySet()).toString());
        fields.put(prefix + "payload", json.containsKey("payload") ? String.valueOf(json.get("payload")) : "absent");
        if (json.get("signatures") instanceof List<?> signatures) {
            fields.put(prefix + "serialization", "general");
            for (int i = 0; i < signatures.size(); i++) {
                Map<String, Object> signature = (Map<String, Object>) signatures.get(i);
                fields.put(prefix + "#" + (i + 1) + " members", new TreeSet<>(signature.keySet()).toString());
                signature(prefix + "#" + (i + 1) + " ", signature, fields);
            }
        } else {
            fields.put(prefix + "serialization", "flattened");
            signature(prefix + "#1 ", json, fields);
        }
    }

    @SuppressWarnings("unchecked")
    private static void signature(String prefix, Map<String, Object> signature, Map<String, String> fields)
            throws Exception {
        if (signature.get("protected") instanceof String encoded) {
            Map<String, Object> header = JsonUtil.parseJson(new String(Base64.getUrlDecoder().decode(encoded),
                    StandardCharsets.UTF_8));
            header.forEach((name, value) -> fields.put(prefix + "protected " + name, canon(value)));
        }
        if (!(signature.get("header") instanceof Map<?, ?> header)) {
            return;
        }
        for (Map.Entry<String, Object> member : ((Map<String, Object>) header).entrySet()) {
            if (!member.getKey().equals("etsiU") || !(member.getValue() instanceof List<?> etsiU)) {
                fields.put(prefix + "header " + member.getKey(), canon(member.getValue()));
                continue;
            }
            for (int j = 0; j < etsiU.size(); j++) {
                Object item = etsiU.get(j);
                String encoding = item instanceof String ? "base64url" : "clear";
                Object decoded = item instanceof String s
                        ? JsonUtil.parseJson(new String(Base64.getUrlDecoder().decode(s), StandardCharsets.UTF_8))
                        : item;
                String key = prefix + "etsiU[" + (j + 1) + "] ";
                Map<String, Object> component = (Map<String, Object>) decoded;
                if (component.size() != 1) {
                    fields.put(key + "component", encoding + " " + canon(component));
                    continue;
                }
                Map.Entry<String, Object> only = component.entrySet().iterator().next();
                if (only.getKey().equals("cSig")) {
                    fields.put(key + "cSig", encoding + " " + (only.getValue() instanceof String ? "compact" : "flattened"));
                    jws(key + "cSig ", only.getValue(), fields);
                } else {
                    fields.put(key + only.getKey(), encoding + " " + canon(only.getValue()));
                }
            }
        }
    }

    /** A JSON value with its object members sorted by name. */
    @SuppressWarnings("unchecked")
    static String canon(Object value) {
        if (value instanceof Map<?, ?> map) {
            List<String> members = new ArrayList<>();
            new TreeMap<>((Map<String, Object>) map).forEach((k, v) -> members.add(string(k) + ":" + canon(v)));
            return "{" + String.join(",", members) + "}";
        }
        if (value instanceof List<?> list) {
            return "[" + String.join(",", list.stream().map(JadesFields::canon).toList()) + "]";
        }
        return value instanceof String s ? string(s) : String.valueOf(value);
    }

    private static String string(String s) {
        StringBuilder out = new StringBuilder("\"");
        for (char ch : s.toCharArray()) {
            switch (ch) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                default -> out.append(ch < 0x20 ? String.format("\\u%04x", (int) ch) : String.valueOf(ch));
            }
        }
        return out.append('"').toString();
    }

    /** Prints each field that differs and whether `expected` accepts it; the number of unexpected ones. */
    static int compare(String name, Map<String, String> dss, Map<String, String> rades,
            List<JadesDifferences.Difference> expected) {
        Map<String, String> union = new TreeMap<>(dss);
        rades.forEach(union::putIfAbsent);
        int unexpected = 0;
        for (String field : union.keySet()) {
            String theirs = dss.getOrDefault(field, "(absent)");
            String ours = rades.getOrDefault(field, "(absent)");
            if (theirs.equals(ours)) {
                continue;
            }
            String reason = reason(name + ": " + field, theirs, ours, expected);
            if (quiet) {
                unexpected += reason == null ? 1 : 0;
            } else if (reason == null) {
                unexpected++;
                System.out.println("DIFFERS  " + name + ": " + field + "\n    DSS:   " + theirs + "\n    rades: " + ours);
            } else {
                System.out.println("expected " + name + ": " + field + " (" + reason + ")");
            }
        }
        if (unexpected == 0 && !quiet) {
            System.out.println("same     " + name);
        }
        return unexpected;
    }

    private static String reason(String field, String dss, String rades, List<JadesDifferences.Difference> expected) {
        for (JadesDifferences.Difference d : expected) {
            if (Pattern.matches(d.field(), field) && d.accepts().test(dss, rades)) {
                return d.reason();
            }
        }
        return null;
    }
}
