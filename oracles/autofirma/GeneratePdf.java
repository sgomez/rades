///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS es.gob.afirma:afirma-crypto-validation:1.8.2
//DEPS es.gob.afirma:afirma-crypto-pdf:1.8.2
//SOURCES Generate.java

import es.gob.afirma.signers.pades.AOPDFSigner;
import es.gob.afirma.signvalidation.SignValidity;
import es.gob.afirma.signvalidation.SignValiderFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Properties;

/** Makes AutoFirma's PDF fixtures with the test PKI; run by hand, the output is committed. */
public class GeneratePdf {
    public static void main(String[] args) throws Exception {
        if (args.length != 3) {
            System.err.println("usage: GeneratePdf <test PKI directory> <output directory> <PDF signed by rades>");
            System.exit(2);
        }
        Path pki = Path.of(args[0]);
        Path out = Path.of(args[1]);
        byte[] blank = withoutLastRevision(Files.readAllBytes(Path.of(args[2])));
        Generate.Signer rsa = Generate.load(pki, "signer-rsa", "SHA256withRSA");
        Generate.Signer ecdsa = Generate.load(pki, "signer-ecdsa", "SHA256withECDSA");
        AOPDFSigner pades = new AOPDFSigner();

        byte[] first = sign(pades, blank, rsa);
        write(out, "pdf-rsa.pdf", first);
        write(out, "pdf-rsa-ecdsa.pdf", sign(pades, first, ecdsa));
    }

    private static byte[] withoutLastRevision(byte[] pdf) {
        String text = new String(pdf, StandardCharsets.ISO_8859_1);
        int end = text.lastIndexOf("%%EOF", text.lastIndexOf("%%EOF") - 1) + "%%EOF\n".length();
        return Arrays.copyOf(pdf, end);
    }

    private static byte[] sign(AOPDFSigner pades, byte[] pdf, Generate.Signer signer) throws Exception {
        return pades.sign(pdf, signer.algorithm(), signer.key(), signer.chain(), new Properties());
    }

    private static void write(Path out, String file, byte[] pdf) throws Exception {
        SignValidity validity = SignValiderFactory.getSignValider(pdf).validate(pdf);
        if (validity.getValidity() != SignValidity.SIGN_DETAIL_TYPE.OK) {
            throw new IllegalStateException(file + " does not verify: " + validity.getValidity() + " " + validity.getError());
        }
        Files.createDirectories(out);
        Files.write(out.resolve(file), pdf);
        System.out.println("wrote " + out.resolve(file));
    }
}
