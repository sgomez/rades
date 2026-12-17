import eu.europa.esig.dss.enumerations.TimestampType;
import eu.europa.esig.dss.spi.x509.tsp.TimestampToken;
import java.nio.file.Files;
import java.nio.file.Path;
import org.bouncycastle.tsp.TimeStampResponse;

/** The tokens of `tests/tsa` that `CompareXades` takes as `AllDataObjectsTimeStamp`. */
class XadesContentStamps {
    static TimestampToken token(Path tsa, String name, String c14n) throws Exception {
        byte[] response = Files.readAllBytes(tsa.resolve(name + ".tsr"));
        TimestampToken stamp = new TimestampToken(new TimeStampResponse(response).getTimeStampToken().getEncoded(),
                TimestampType.ALL_DATA_OBJECTS_TIMESTAMP);
        stamp.setCanonicalizationMethod(c14n);
        return stamp;
    }
}
