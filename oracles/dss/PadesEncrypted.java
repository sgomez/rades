import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;

/** What `ComparePades` needs for the encrypted PDFs. */
class PadesEncrypted {
    /** The texts of `tests/pades_encrypted_sign.rs`. */
    static final Consumer<PAdESSignatureParameters> TEXTS = parameters -> {
        parameters.setSignerName("Test Signer");
        parameters.setReason("Approval");
        parameters.setLocation("Sevilla");
        parameters.setContactInfo("sign@example.org");
    };

    /** The password of each encrypted file of the manifest in `dir`. */
    static Map<String, String> passwords(Path dir) throws IOException {
        Map<String, String> passwords = new TreeMap<>();
        for (String line : Files.readAllLines(dir.resolve("manifest-encrypted.tsv"))) {
            if (line.startsWith("#password ")) {
                String[] entry = line.trim().split("\\s+");
                passwords.put(entry[1], entry[2]);
            }
        }
        return passwords;
    }
}
