import java.util.Map;

/** The differences with DSS that `CompareXades` accepts. */
class XadesDifferences {
    /** A regular expression over `<case>: <field>`, to the reason rades and DSS may differ there. */
    static final Map<String, String> EXPECTED = Map.of(
            ".*: xml declaration",
            "DSS serializes the document again, with standalone=\"no\"; rades keeps the input's bytes (ADR-0004)",
            ".*: .*/xades:IssuerSerialV2\\[\\d+\\].*",
            "EN 319 132-1 says IssuerSerialV2 should not be present",
            "(.*keyinfo.*|facturae-.*): .*/(ds:Reference|xades:DataObjectFormat)\\[\\d+\\].*",
            "with a signed KeyInfo, DSS puts its reference last and rades the SignedProperties one (#239)",
            ".*: .*/xades:CommitmentTypeId\\[\\d+\\]/xades:Description\\[\\d+\\].*",
            "rades writes the commitment type's URI only",
            "bt-autofirma-.*: .*/(xades:QualifyingProperties|ds:XPath)\\[1\\]",
            "DSS serializes AutoFirma's signature again, dropping the namespace declarations it finds redundant; rades "
                    + "keeps the input's bytes (ADR-0004)",
            "(.*-commitment-objects|enveloping-individual-all-time-stamps): .*/xades:CommitmentTypeIndication\\[\\d+\\]/xades:ObjectReference\\[\\d+\\]",
            "an ObjectReference is `#` and a reference's Id, which carries the signature's own stem; the position is the same",
            "policy-store.*: .*/xades141:SignaturePolicyStore\\[1\\]",
            "rades gives the store an Id, which it needs to find it when it checks that earlier signatures cover the "
                    + "same octets; DSS gives none",
            ".*detached.*-cosign: location",
            "rades puts a co-signature of a detached signature in the root that holds both; DSS writes a file of its own");
}
