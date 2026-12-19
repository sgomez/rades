import eu.europa.esig.dss.enumerations.CommitmentTypeEnum;
import eu.europa.esig.dss.enumerations.TimestampType;
import eu.europa.esig.dss.model.CommonCommitmentType;
import eu.europa.esig.dss.model.SignerLocation;
import eu.europa.esig.dss.spi.x509.tsp.TimestampInclude;
import eu.europa.esig.dss.spi.x509.tsp.TimestampToken;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.tsp.TimeStampResponse;

/** The inputs of `tests/integration/dss_xades_individual_time_stamp.rs` that DSS needs beyond the content; `r-<id>-<n>` names a reference. */
class XadesIndividualStamps {
    static void apply(XAdESSignatureParameters parameters, String name, Path tsa, String c14n) throws Exception {
        String id = parameters.getDeterministicId();
        String r1 = name.startsWith("enveloped") ? "r-1" : "r-" + id + "-1";
        String r2 = "r-" + id + "-2";
        List<TimestampToken> tokens = new ArrayList<>();
        switch (name) {
            case "enveloping-individual-time-stamp" -> tokens.add(individual(tsa, "both", c14n, r2, r1));
            case "enveloped-individual-time-stamp" -> tokens.add(individual(tsa, "enveloped", c14n, r1));
            case "detached-individual-time-stamp" -> tokens.add(individual(tsa, "second", c14n, r2));
            case "enveloping-individual-all-time-stamps" -> {
                CommonCommitmentType origin = new CommonCommitmentType();
                origin.setUri(CommitmentTypeEnum.ProofOfOrigin.getUri());
                origin.setSignedDataObjects("#" + r2);
                parameters.bLevel().setCommitmentTypeIndications(List.of(origin));
                SignerLocation location = new SignerLocation();
                location.setCountry("ES");
                location.setLocality("Testville");
                parameters.bLevel().setSignerLocation(location);
                parameters.bLevel().setClaimedSignerRoles(List.of("supplier"));
                tokens.add(XadesContentStamps.token(tsa, "bt-xades-ct-two", c14n));
                tokens.add(individual(tsa, "second", c14n, r2));
                tokens.add(individual(tsa, "first", c14n, r1));
            }
            default -> throw new IllegalArgumentException("no individual time stamp case " + name);
        }
        parameters.setContentTimestamps(tokens);
    }

    private static TimestampToken individual(Path tsa, String name, String c14n, String... references) throws Exception {
        byte[] response = Files.readAllBytes(tsa.resolve("bt-xades-it-" + name + ".tsr"));
        TimestampToken stamp = new TimestampToken(new TimeStampResponse(response).getTimeStampToken().getEncoded(),
                TimestampType.INDIVIDUAL_DATA_OBJECTS_TIMESTAMP);
        stamp.setCanonicalizationMethod(c14n);
        List<TimestampInclude> includes = new ArrayList<>();
        for (String reference : references) {
            includes.add(new TimestampInclude(reference, true));
        }
        stamp.setTimestampIncludes(includes);
        return stamp;
    }
}
