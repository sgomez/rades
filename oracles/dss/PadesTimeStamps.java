import eu.europa.esig.dss.model.TimestampBinary;
import eu.europa.esig.dss.spi.x509.tsp.TSPSource;
import java.nio.file.Files;
import java.nio.file.Path;
import org.bouncycastle.tsp.TimeStampResponse;

/** The tokens of `tests/tsa` that `ComparePades` answers DSS's requests with. */
class PadesTimeStamps {
    /** Answers any request with the token rades added: it stamps rades' signature value, which is not DSS'. */
    static TSPSource recorded(Path pki, String name) throws Exception {
        return token(pki, name.startsWith("bt-doc-") ? name : name.replace("bt-", "bt-pades-"));
    }

    static TSPSource token(Path pki, String file) throws Exception {
        Path response = pki.resolveSibling("tsa").resolve(file + ".tsr");
        byte[] token = new TimeStampResponse(Files.readAllBytes(response)).getTimeStampToken().getEncoded();
        return (algorithm, digest) -> new TimestampBinary(token);
    }
}
