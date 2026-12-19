///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS es.gob.afirma:afirma-crypto-cades:1.8.2
//DEPS es.gob.afirma:afirma-crypto-xades:1.8.2

import es.gob.afirma.signers.cades.asic.AOCAdESASiCSSigner;
import es.gob.afirma.signers.xades.asic.AOXAdESASiCSSigner;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.Properties;

/** Makes AutoFirma's ASiC-S fixtures with the test PKI; run by hand, the output is committed. */
public class GenerateAsic {
    private static final char[] PASSWORD = "rades".toCharArray();

    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            System.err.println("usage: GenerateAsic <test PKI directory> <output directory>");
            System.exit(2);
        }
        Path pki = Path.of(args[0]);
        Path out = Path.of(args[1]);
        byte[] content = Files.readAllBytes(pki.resolve("content.txt"));
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(pki.resolve("signer-rsa.p12"))) {
            store.load(in, PASSWORD);
        }
        PrivateKey key = (PrivateKey) store.getKey("signer-rsa", PASSWORD);
        Certificate[] chain = store.getCertificateChain("signer-rsa");

        Files.createDirectories(out);
        Files.write(out.resolve("asic-s-cades-rsa.asics"),
                new AOCAdESASiCSSigner().sign(content, "SHA256withRSA", key, chain, new Properties()));
        Files.write(out.resolve("asic-s-xades-rsa.asics"),
                new AOXAdESASiCSSigner().sign(content, "SHA256withRSA", key, chain, new Properties()));
        System.out.println("wrote " + out);
    }
}
