# The AGE 1.9 recipe, the one exception to "old forms are read, not created"

rades creates only what EN 319 132-1 V1.3.1 allows, and it forbids `SigningCertificate`, `SignerRole` and `SignatureProductionPlace` in their v1 form in a new signature. `@firma`'s validators disagree under the AGE policy 1.9: `VALIDe` rejects `SigningCertificateV2` there and accepts the v1 properties, with every check passing (#248, #252, #254). The 2016 NTI of signature policy (BOE-A-2016-10146) still allows TS 101 903 1.2.2 and 1.3.2 "por compatibilidad" while it recommends the formats of Decision 2015/1506, and the PAe lists no AGE policy after 1.9. Sites that demand `FirmaAGE` will keep checking against 1.9, so rFirma cannot leave its Java bridge for them without these properties.

So a separate recipe creates them, outside baseline, and nothing else in rades does.

## Consequences

- **A separate entry point with its own options type**: `Document::sign_age`, `co_sign_age` and `countersign_age`, with `AgeOptions`. No Cargo feature and no flag on the baseline `Options`, so nobody writes v1 properties without asking for them.
- **`AgeOptions` cannot express another policy or a V2 property.** The policy is always `ExplicitPolicy::age_v1_9`.
- **Written always**: `SigningCertificate` with `CertDigest` and an `IssuerSerial` of an RFC 4514 issuer and a decimal serial, and at least one `DataObjectFormat`, which the policy makes mandatory; a countersignature gets one of `text/xml`. `SignerRole` and `SignatureProductionPlace` in v1 when given. v1 has no street, so a postal address is refused.
- **Packagings**: enveloped, alone or open, and internally detached, the two the policy names. Enveloping and externally detached are refused with an error, never switched to another packaging as AutoFirma does.
- **The rest is baseline's**: algorithms, the `CertDigest` algorithm, canonicalizations (C14N 1.1 by default for the content), signed `KeyInfo`, commitments, content time stamps, and how earlier signatures are protected. Co-signing, countersigning and B-T go through the same operations; the recipe governs only the signature it creates, so a baseline signature can be countersigned under it and the other way round.
- **A recipe signature is not baseline**, nor is its B-T. DSS and `VALIDe` label these files B-B; their manifest lines record what DSS reports, and they are not sent to the ETSI conformance checker.
- **Baseline still signs under the AGE policy 1.9**, with V2 properties, for validators that follow the standard.

## Considered Options

- **A flag on the baseline `Options`**, as the trial did. Rejected: a baseline signature could then carry forbidden properties by mistake.
- **Matching AutoFirma's output.** Rejected: only the three properties differ from baseline; the rest of AutoFirma's form, and its silent switch of packaging, are not what `VALIDe` needs.
- **No recipe, V2 only.** Rejected: `VALIDe` rejects it under AGE 1.9, so those signatures would stay on the Java bridge.
