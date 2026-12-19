import java.util.List;
import java.util.Map;
import java.util.function.BiPredicate;
import org.jose4j.json.JsonUtil;

/** The differences with DSS that `CompareJades` accepts. */
class JadesDifferences {
    /** A regular expression over `<case>: <field>`, why rades and DSS may differ there, and which values may. */
    record Difference(String field, String reason, BiPredicate<String, String> accepts) {}

    static final List<Difference> EXPECTED = List.of(
            new Difference(".*: (.* )?protected srCms",
                    "DSS adds its own name of each commitment type as the optional desc; rades writes the id alone, "
                            + "which Dss.java checks through #dss-commitment",
                    JadesDifferences::descDropped),
            new Difference(".*: (.* )?etsiU\\[\\d+\\] sigPSt",
                    "DSS writes sigPolDoc as padded base64, rades as unpadded base64url; the document is the same",
                    JadesDifferences::sigPolDocUnpadded),
            new Difference(".*: (.* )?protected x5t#o",
                    "TS 119 182-1 5.2.2.2 names digAlg from the IANA Named Information Hash Algorithm Registry "
                            + "(sha-384); DSS writes its own short name (S384)",
                    JadesDifferences::shortHashName),
            new Difference(".*: (.* )?protected sigD",
                    "DSS adds ctys, the optional media type of each document, with octet-stream for one it does not know; "
                            + "rades has no media type to give and writes none",
                    JadesDifferences::ctysDropped));

    /** Whether `rades` is `dss` with its `sigPolDoc` as unpadded base64url. */
    static boolean sigPolDocUnpadded(String dss, String rades) {
        try {
            int space = dss.indexOf(' ');
            if (space < 0) {
                return false;
            }
            Map<String, Object> store = new java.util.LinkedHashMap<>(JsonUtil.parseJson(dss.substring(space + 1)));
            if (store.get("sigPolDoc") instanceof String doc) {
                store.put("sigPolDoc", doc.replace("=", "").replace('+', '-').replace('/', '_'));
            }
            return (dss.substring(0, space + 1) + JadesFields.canon(store)).equals(rades);
        } catch (Exception e) {
            return false;
        }
    }

    /** Whether `rades` is `dss` with its `S<bits>` digAlg named as the IANA registry does. */
    static boolean shortHashName(String dss, String rades) {
        return dss.replaceFirst("\"digAlg\":\"S(\\d+)\"", "\"digAlg\":\"sha-$1\"").equals(rades);
    }

    /** Whether `rades` is `dss` with its `ctys` left out. */
    @SuppressWarnings("unchecked")
    static boolean ctysDropped(String dss, String rades) {
        try {
            Object value = JsonUtil.parseJson("{\"v\":" + dss + "}").get("v");
            if (!(value instanceof Map<?, ?> sigD)) {
                return false;
            }
            ((Map<String, Object>) sigD).remove("ctys");
            return JadesFields.canon(value).equals(rades);
        } catch (Exception e) {
            return false;
        }
    }

    /** Whether `rades` is `dss` with the `desc` of every `commId` left out. */
    @SuppressWarnings("unchecked")
    static boolean descDropped(String dss, String rades) {
        try {
            Object value = JsonUtil.parseJson("{\"v\":" + dss + "}").get("v");
            if (!(value instanceof List<?> commitments)) {
                return false;
            }
            for (Object commitment : commitments) {
                if (commitment instanceof Map<?, ?> c && c.get("commId") instanceof Map<?, ?> id) {
                    ((Map<String, Object>) id).remove("desc");
                }
            }
            return JadesFields.canon(value).equals(rades);
        } catch (Exception e) {
            return false;
        }
    }
}
