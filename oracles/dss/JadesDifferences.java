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
                    JadesDifferences::descDropped));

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
