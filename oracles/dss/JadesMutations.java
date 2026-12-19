import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.jose4j.json.JsonUtil;

/**
 * Copies of a DSS JWS written again with other member order and whitespace, which the comparison accepts, and with one
 * change each for every option of its case, which it fails: the comparison is shown to see each option.
 */
class JadesMutations {
    /** A JWS opened for editing: each protected header and `etsiU` component decoded, with its encoding kept. */
    private static final class Jws {
        boolean compact;
        Map<String, Object> top;
        final List<Map<String, Object>> signatures = new ArrayList<>();
        final List<Map<String, Object>> headers = new ArrayList<>();
        final List<List<Boolean>> encoded = new ArrayList<>();

        Map<String, Object> header() {
            return headers.get(headers.size() - 1);
        }

        @SuppressWarnings("unchecked")
        List<Object> etsiU() {
            Map<String, Object> signature = signatures.get(signatures.size() - 1);
            Map<String, Object> unprotected = (Map<String, Object>) signature.get("header");
            return unprotected == null ? List.of() : (List<Object>) unprotected.getOrDefault("etsiU", List.of());
        }

        @SuppressWarnings("unchecked")
        Map<String, Object> component(String name) {
            List<Object> etsiU = etsiU();
            for (int i = etsiU.size() - 1; i >= 0; i--) {
                Map<String, Object> component = (Map<String, Object>) etsiU.get(i);
                if (component.containsKey(name)) {
                    return component;
                }
            }
            throw new IllegalStateException("no etsiU component " + name);
        }
    }

    /** A copy of a parsed value in maps and lists that take a changed member. */
    @SuppressWarnings("unchecked")
    private static Object plain(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> copy = new LinkedHashMap<>();
            ((Map<String, Object>) map).forEach((k, v) -> copy.put(k, plain(v)));
            return copy;
        }
        if (value instanceof List<?> list) {
            return new ArrayList<>(list.stream().map(JadesMutations::plain).toList());
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parse(String json) throws Exception {
        return (Map<String, Object>) plain(JsonUtil.parseJson(json));
    }

    @SuppressWarnings("unchecked")
    private static Jws open(String text) throws Exception {
        Jws jws = new Jws();
        if (!text.startsWith("{")) {
            String[] parts = text.split("\\.", -1);
            jws.compact = true;
            jws.top = new LinkedHashMap<>(Map.of("protected", parts[0], "payload", parts[1], "signature", parts[2]));
            jws.signatures.add(jws.top);
        } else {
            jws.top = parse(text);
            if (jws.top.get("signatures") instanceof List<?> all) {
                all.forEach(s -> jws.signatures.add((Map<String, Object>) s));
            } else {
                jws.signatures.add(jws.top);
            }
        }
        for (Map<String, Object> signature : jws.signatures) {
            jws.headers.add(parse(new String(decode((String) signature.get("protected")), StandardCharsets.UTF_8)));
            List<Boolean> encoded = new ArrayList<>();
            if (signature.get("header") instanceof Map<?, ?> header && header.get("etsiU") instanceof List<?> etsiU) {
                List<Object> components = new ArrayList<>();
                for (Object item : etsiU) {
                    encoded.add(item instanceof String);
                    components.add(item instanceof String s ? parse(new String(decode(s), StandardCharsets.UTF_8)) : item);
                }
                ((Map<String, Object>) header).put("etsiU", components);
            }
            jws.encoded.add(encoded);
        }
        return jws;
    }

    @SuppressWarnings("unchecked")
    private static String write(Jws jws, boolean reorder) {
        for (int i = 0; i < jws.signatures.size(); i++) {
            Map<String, Object> signature = jws.signatures.get(i);
            signature.put("protected", encode(json(jws.headers.get(i), reorder, "")));
            if (signature.get("header") instanceof Map<?, ?> header && header.get("etsiU") instanceof List<?> etsiU) {
                List<Object> items = new ArrayList<>();
                for (int j = 0; j < etsiU.size(); j++) {
                    boolean b64 = j < jws.encoded.get(i).size() ? jws.encoded.get(i).get(j) : true;
                    items.add(b64 ? encode(json(etsiU.get(j), reorder, "")) : etsiU.get(j));
                }
                ((Map<String, Object>) header).put("etsiU", items);
            }
        }
        if (jws.compact) {
            return jws.top.get("protected") + "." + jws.top.get("payload") + "." + jws.top.get("signature");
        }
        return json(jws.top, reorder, reorder ? "\n" : "");
    }

    /** JSON of a value; `reorder` reverses the members of every object, `newline` indents them. */
    @SuppressWarnings("unchecked")
    private static String json(Object value, boolean reorder, String newline) {
        String inner = newline.isEmpty() ? "" : newline + "  ";
        if (value instanceof Map<?, ?> map) {
            List<String> members = new ArrayList<>();
            ((Map<String, Object>) map).forEach((k, v) -> members.add(inner + JadesFields.canon(k) + (newline.isEmpty() ? ":" : ": ")
                    + json(v, reorder, inner)));
            if (reorder) {
                Collections.reverse(members);
            }
            return "{" + String.join(",", members) + newline + "}";
        }
        if (value instanceof List<?> list) {
            return "[" + String.join(",", list.stream().map(v -> json(v, reorder, inner)).toList()) + "]";
        }
        return JadesFields.canon(value);
    }

    private static byte[] decode(String s) {
        return Base64.getUrlDecoder().decode(s);
    }

    private static String encode(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    /** Another value of the same kind. */
    @SuppressWarnings("unchecked")
    private static Object perturb(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> copy = new LinkedHashMap<>((Map<String, Object>) map);
            copy.put("mutated", 1L);
            return copy;
        }
        if (value instanceof List<?> list) {
            List<Object> copy = new ArrayList<>(list);
            if (copy.size() > 1) {
                copy.remove(copy.size() - 1);
            } else {
                copy.add("mutated");
            }
            return copy;
        }
        if (value instanceof Long n) {
            return n + 1;
        }
        if (value instanceof Boolean b) {
            return !b;
        }
        return value + "A";
    }

    private record Mutation(String what, Consumer<Jws> edit) {}

    private static Mutation member(String name) {
        return new Mutation("protected " + name, jws -> jws.header().put(name, perturb(jws.header().get(name))));
    }

    private static Mutation component(String name) {
        return new Mutation("etsiU " + name, jws -> jws.component(name).put(name, perturb(jws.component(name).get(name))));
    }

    /** One change for each column and option of the case. */
    @SuppressWarnings("unchecked")
    private static List<Mutation> mutations(JadesCase c) {
        List<Mutation> all = new ArrayList<>();
        if (c.has("countersign-of")) {
            all.add(new Mutation("cSig iat", jws -> {
                Map<String, Object> component = jws.component("cSig");
                try {
                    Object cSig = component.get("cSig");
                    Jws inner = open(cSig instanceof String s ? s : json(cSig, false, ""));
                    inner.header().put("iat", perturb(inner.header().get("iat")));
                    String written = write(inner, false);
                    component.put("cSig", cSig instanceof String ? written : parse(written));
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            }));
            return all;
        }
        if (c.has("augment-of")) {
            all.add(component("sigTst"));
            return all;
        }
        all.add(member("iat"));
        all.add(member("alg"));
        all.add(new Mutation("payload", jws -> {
            Object payload = jws.top.get("payload");
            if (payload == null || payload.toString().isEmpty()) {
                jws.top.put("payload", "bXV0YXRlZA");
            } else if (c.detached()) {
                jws.top.remove("payload");
            } else {
                jws.top.put("payload", perturb(payload));
            }
        }));
        if (c.packaging().startsWith("object-id")) {
            all.add(member("sigD"));
        }
        if (!c.b64()) {
            all.add(member("b64"));
        }
        if (c.serialization().equals("flattened")) {
            all.add(new Mutation("flattened as general", jws -> {
                Map<String, Object> signature = new LinkedHashMap<>();
                for (String key : List.of("protected", "header", "signature")) {
                    if (jws.top.containsKey(key)) {
                        signature.put(key, jws.top.remove(key));
                    }
                }
                jws.top.put("signatures", new ArrayList<>(List.of(signature)));
            }));
        }
        for (String option : c.options().keySet()) {
            switch (option) {
                case "kid", "typ", "x5t-o" -> all.add(new Mutation("protected " + option, jws -> jws.header().remove(
                        option.equals("x5t-o") ? "x5t#o" : option)));
                case "commitment" -> {
                    all.add(member("srCms"));
                    all.add(new Mutation("srCms id with its desc left out", jws -> {
                        withoutDesc(jws);
                        Map<String, Object> id = commId(jws);
                        id.put("id", perturb(id.get("id")));
                    }));
                }
                case "role" -> all.add(member("srAts"));
                case "place" -> all.add(member("sigPl"));
                case "policy" -> all.add(member("sigPId"));
                case "content-time-stamp" -> all.add(member("adoTst"));
                case "policy-store" -> all.add(component("sigPSt"));
                case "x5c" -> {
                    switch (c.option("x5c")) {
                        case "etsiU" -> all.add(component("x5c"));
                        case "unprotected" -> all.add(new Mutation("header x5c", jws -> {
                            Map<String, Object> header = (Map<String, Object>) jws.signatures.get(jws.signatures.size() - 1)
                                    .get("header");
                            header.put("x5c", perturb(header.get("x5c")));
                        }));
                        case "protected" -> all.add(member("x5c"));
                        default -> { }
                    }
                }
                case "etsiu" -> all.add(new Mutation("etsiU encoding", jws -> jws.encoded.get(jws.signatures.size() - 1)
                        .set(0, true)));
                case "cosign-of" -> all.add(new Mutation("first signature dropped", jws -> {
                    ((List<Object>) jws.top.get("signatures")).remove(0);
                    jws.signatures.remove(0);
                    jws.headers.remove(0);
                    jws.encoded.remove(0);
                }));
                default -> { }
            }
        }
        return all;
    }

    /** The `commId` of the first commitment of the last signature. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> commId(Jws jws) {
        List<Object> commitments = (List<Object>) jws.header().get("srCms");
        return (Map<String, Object>) ((Map<String, Object>) commitments.get(0)).get("commId");
    }

    /** Leaves out the `desc` of every commitment, as rades writes them. */
    @SuppressWarnings("unchecked")
    private static void withoutDesc(Jws jws) {
        for (Object commitment : (List<Object>) jws.header().get("srCms")) {
            ((Map<String, Object>) ((Map<String, Object>) commitment).get("commId")).remove("desc");
        }
    }

    /** The changes `JadesDifferences` accepts, one for each of its entries the case reaches. */
    @SuppressWarnings("unchecked")
    private static List<Mutation> accepted(JadesCase c) {
        List<Mutation> all = new ArrayList<>();
        if (c.has("commitment") && c.base() == null) {
            all.add(new Mutation("srCms desc left out", JadesMutations::withoutDesc));
        }
        if (c.has("policy-store") && c.base() == null) {
            all.add(new Mutation("sigPolDoc unpadded base64url", jws -> {
                Map<String, Object> component = jws.component("sigPSt");
                Map<String, Object> store = new LinkedHashMap<>((Map<String, Object>) component.get("sigPSt"));
                store.put("sigPolDoc", ((String) store.get("sigPolDoc")).replace("=", "").replace('+', '-').replace('/', '_'));
                component.put("sigPSt", store);
            }));
        }
        return all;
    }

    /** Checks the accepted rewrites and the mutations of every case's JWS in `dir`; the number of failures. */
    static int run(java.nio.file.Path dir, List<JadesCase> cases) throws Exception {
        int failures = 0;
        int checked = 0;
        int missed = 0;
        for (JadesCase c : cases) {
            String text = new String(java.nio.file.Files.readAllBytes(dir.resolve(c.file())), StandardCharsets.UTF_8).trim();
            byte[] original = text.getBytes(StandardCharsets.UTF_8);
            byte[] rewritten = write(open(text), true).getBytes(StandardCharsets.UTF_8);
            if (CompareJades.compare(c.name() + " rewritten", original, rewritten) != 0) {
                failures++;
                System.out.println("MISMATCH " + c.name() + ": the comparison refuses the same JWS written again");
            }
            JadesFields.quiet = true;
            for (Mutation m : accepted(c)) {
                Jws jws = open(text);
                m.edit().accept(jws);
                if (CompareJades.compare(c.name(), original, write(jws, false).getBytes(StandardCharsets.UTF_8)) != 0) {
                    failures++;
                    System.out.println("MISMATCH " + c.name() + ": the comparison refuses an accepted " + m.what());
                }
            }
            for (Mutation m : mutations(c)) {
                checked++;
                Jws jws = open(text);
                m.edit().accept(jws);
                byte[] mutated = write(jws, false).getBytes(StandardCharsets.UTF_8);
                if (CompareJades.compare(c.name() + " with " + m.what() + " changed", original, mutated) == 0) {
                    failures++;
                    missed++;
                    System.out.println("MISMATCH " + c.name() + ": the comparison accepts a changed " + m.what());
                }
            }
            JadesFields.quiet = false;
            System.out.println("ok       " + c.name() + ": written again and mutated");
        }
        System.out.println("the comparison accepts " + cases.size() + " JWS written again and fails " + (checked - missed)
                + " of " + checked + " mutations");
        return failures;
    }
}
