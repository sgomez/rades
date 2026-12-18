///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS es.gob.afirma:afirma-crypto-validation:1.8.2
//DEPS es.gob.afirma:afirma-crypto-xades:1.8.2

import es.gob.afirma.core.signers.CounterSignTarget;
import es.gob.afirma.core.signers.ExtraParamsProcessor;
import es.gob.afirma.signers.xades.AOFacturaESigner;
import es.gob.afirma.signers.xades.AOXAdESSigner;
import es.gob.afirma.signvalidation.SignValidity;
import es.gob.afirma.signvalidation.SignValiderFactory;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.util.Properties;

/** Makes AutoFirma's XAdES fixtures with the test PKI; run by hand, the output is committed. */
public class GenerateXades {
    private static final char[] PASSWORD = "rades".toCharArray();
    private static final byte[] XML = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<document><text>rades test content</text></document>\n"
            .getBytes(StandardCharsets.UTF_8);

    private static final byte[] INVOICE = String.join("\n",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<fe:Facturae xmlns:fe=\"http://www.facturae.es/Facturae/2014/v3.2.1/Facturae\">",
            "  <FileHeader><SchemaVersion>3.2.1</SchemaVersion><Modality>I</Modality><InvoiceIssuerType>EM</InvoiceIssuerType></FileHeader>",
            "  <Parties><SellerParty><TaxIdentification><PersonTypeCode>J</PersonTypeCode><ResidenceTypeCode>R</ResidenceTypeCode><TaxIdentificationNumber>A00000000</TaxIdentificationNumber></TaxIdentification></SellerParty>",
            "  <BuyerParty><TaxIdentification><PersonTypeCode>J</PersonTypeCode><ResidenceTypeCode>R</ResidenceTypeCode><TaxIdentificationNumber>B00000000</TaxIdentificationNumber></TaxIdentification></BuyerParty></Parties>",
            "  <Invoices><Invoice><InvoiceHeader><InvoiceNumber>TEST-0001</InvoiceNumber></InvoiceHeader></Invoice></Invoices>",
            "</fe:Facturae>",
            "").getBytes(StandardCharsets.UTF_8);

    record Signer(String name, String algorithm, PrivateKey key, Certificate[] chain) {}

    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            System.err.println("usage: GenerateXades <test PKI directory> <output directory>");
            System.exit(2);
        }
        Path pki = Path.of(args[0]);
        Path out = Path.of(args[1]);
        byte[] content = Files.readAllBytes(pki.resolve("content.txt"));
        Signer rsa = load(pki, "signer-rsa", "SHA256withRSA");
        Signer rsa512 = new Signer(rsa.name(), "SHA512withRSA", rsa.key(), rsa.chain());
        AOXAdESSigner xades = new AOXAdESSigner();

        byte[] enveloping = xades.sign(content, rsa.algorithm(), rsa.key(), rsa.chain(), params("XAdES Enveloping"));
        write(out, "xades-enveloping-rsa.xml", enveloping);
        write(out, "xades-enveloped-rsa-sha512.xml", xades.sign(XML, rsa512.algorithm(), rsa512.key(), rsa512.chain(), params("XAdES Enveloped")));
        write(out, "xades-detached-rsa.xml", xades.sign(content, rsa.algorithm(), rsa.key(), rsa.chain(), params("XAdES Detached")));
        Properties external = params("XAdES Externally Detached");
        external.setProperty("uri", "content.txt");
        // AutoFirma signs externally detached content by the digest it is given, of its default reference digest algorithm.
        byte[] digest = java.security.MessageDigest.getInstance("SHA-512").digest(content);
        save(out, "xades-externally-detached-rsa.xml", xades.sign(digest, rsa.algorithm(), rsa.key(), rsa.chain(), external));

        Properties age = params("XAdES Enveloped");
        age.setProperty("expPolicy", "FirmaAGE");
        write(out, "xades-enveloped-rsa-age.xml", xades.sign(XML, rsa.algorithm(), rsa.key(), rsa.chain(), ExtraParamsProcessor.expandProperties(age, XML, "XAdES")));

        write(out, "xades-facturae-rsa.xml", new AOFacturaESigner().sign(INVOICE, rsa.algorithm(), rsa.key(), rsa.chain(), new Properties()));

        write(out, "xades-countersigned-rsa.xml", xades.countersign(
                enveloping, rsa512.algorithm(), CounterSignTarget.TREE, null, rsa512.key(), rsa512.chain(), params("XAdES Enveloping")));
    }

    static Signer load(Path pki, String name, String algorithm) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(pki.resolve(name + ".p12"))) {
            store.load(in, PASSWORD);
        }
        return new Signer(
                name, algorithm, (PrivateKey) store.getKey(name, PASSWORD), store.getCertificateChain(name));
    }

    private static Properties params(String format) {
        Properties params = new Properties();
        params.setProperty("format", format);
        return params;
    }

    private static void write(Path out, String file, byte[] signature) throws Exception {
        SignValidity validity = SignValiderFactory.getSignValider(signature).validate(signature);
        if (validity.getValidity() != SignValidity.SIGN_DETAIL_TYPE.OK) {
            throw new IllegalStateException(file + " does not verify: " + validity.getValidity() + " " + validity.getError() + " " + validity.getErrorException());
        }
        save(out, file, signature);
    }

    /** Writes a signature AutoFirma cannot verify itself: an externally detached one, whose content it does not resolve. */
    private static void save(Path out, String file, byte[] signature) throws Exception {
        Files.createDirectories(out);
        Files.write(out.resolve(file), signature);
        System.out.println("wrote " + out.resolve(file));
    }
}
