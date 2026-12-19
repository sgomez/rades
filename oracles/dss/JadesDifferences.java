import java.util.Map;

/** The differences with DSS that `CompareJades` accepts. */
class JadesDifferences {
    /** A regular expression over `<case>: <field>`, to the reason rades and DSS may differ there. */
    static final Map<String, String> EXPECTED = Map.of(
            "(flattened-attributes|flattened-attributes-countersign|general-content-time-stamp): (.* )?protected srCms",
            "DSS adds its own name of each commitment type as the optional desc; rades writes the id alone, which "
                    + "Dss.java checks through #dss-commitment");
}
