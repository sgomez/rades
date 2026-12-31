///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS org.bouncycastle:bcpkix-jdk18on:1.87

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.ocsp.*;
import org.bouncycastle.asn1.x509.*;

/** Writes the OCSP request and responses of this directory, about certificates of ../pki. */
public class Generate {
    static final ASN1ObjectIdentifier SHA1 = new ASN1ObjectIdentifier("1.3.14.3.2.26");
    static final ASN1ObjectIdentifier SHA256 = new ASN1ObjectIdentifier("2.16.840.1.101.3.4.2.1");

    public static void main(String[] args) throws Exception {
        var request = new TBSRequest((GeneralName) null,
                new DERSequence(new Request(certId(SHA1, "signer-rsa"), null)), nonce(0x11));
        write("request.der", new OCSPRequest(request, null));

        write("good.ocsp", response(false, nonce(0x11), false, "20260101000000.125Z",
                single("signer-rsa", SHA1, new CertStatus(), "20260101000000.5Z", "20260201000000.25Z")));
        write("no-nonce.ocsp", response(true, null, true, "20260101000000Z",
                single("signer-rsa", SHA256, new CertStatus(), "20260101000000Z", null)));
        write("wrong-nonce.ocsp", response(false, nonce(0x22), false, "20260101000000Z",
                single("signer-rsa", SHA1, new CertStatus(), "20260101000000Z", null)));
        var revoked = new CertStatus(new RevokedInfo(new ASN1GeneralizedTime("20251201000000.75Z"),
                CRLReason.lookup(CRLReason.keyCompromise)));
        write("revoked.ocsp", response(false, null, false, "20260101000000Z",
                single("signer-ecdsa", SHA1, new CertStatus(2, DERNull.INSTANCE), "20260101000000Z", null),
                single("signer-rsa", SHA1, revoked, "20260101000000Z", null)));
        write("other-certificate.ocsp", response(false, nonce(0x11), false, "20260101000000Z",
                single("signer-ecdsa", SHA1, new CertStatus(), "20260101000000Z", null)));
    }

    static Extensions nonce(int octet) throws Exception {
        var value = new byte[32];
        Arrays.fill(value, (byte) octet);
        return new Extensions(new Extension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce, false,
                new DEROctetString(value).getEncoded()));
    }

    static org.bouncycastle.asn1.x509.Certificate certificate(String name) throws Exception {
        var factory = CertificateFactory.getInstance("X.509");
        var der = factory.generateCertificate(
                new ByteArrayInputStream(Files.readAllBytes(Path.of("../pki/" + name + ".crt")))).getEncoded();
        return org.bouncycastle.asn1.x509.Certificate.getInstance(der);
    }

    static byte[] hash(ASN1ObjectIdentifier algorithm, byte[] data) throws Exception {
        return MessageDigest.getInstance(algorithm.equals(SHA1) ? "SHA-1" : "SHA-256").digest(data);
    }

    static CertID certId(ASN1ObjectIdentifier algorithm, String name) throws Exception {
        var certificate = certificate(name);
        var issuerKey = certificate("intermediate").getSubjectPublicKeyInfo().getPublicKeyData().getBytes();
        return new CertID(new AlgorithmIdentifier(algorithm, DERNull.INSTANCE),
                new DEROctetString(hash(algorithm, certificate.getIssuer().getEncoded())),
                new DEROctetString(hash(algorithm, issuerKey)),
                certificate.getSerialNumber());
    }

    static SingleResponse single(String name, ASN1ObjectIdentifier algorithm, CertStatus status,
            String thisUpdate, String nextUpdate) throws Exception {
        return new SingleResponse(certId(algorithm, name), status, new ASN1GeneralizedTime(thisUpdate),
                nextUpdate == null ? null : new ASN1GeneralizedTime(nextUpdate), (Extensions) null);
    }

    static OCSPResponse response(boolean byKey, Extensions extensions, boolean embed, String producedAt,
            SingleResponse... singles) throws Exception {
        var intermediate = certificate("intermediate");
        var responder = byKey
                ? new ResponderID(new DEROctetString(
                        hash(SHA1, intermediate.getSubjectPublicKeyInfo().getPublicKeyData().getBytes())))
                : new ResponderID(intermediate.getSubject());
        var data = new ResponseData(responder, new ASN1GeneralizedTime(producedAt),
                new DERSequence(singles), extensions);
        var signer = Signature.getInstance("SHA384withECDSA");
        signer.initSign(key());
        signer.update(data.getEncoded("DER"));
        var basic = new BasicOCSPResponse(data,
                new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.2.840.10045.4.3.3")),
                new DERBitString(signer.sign()), embed ? new DERSequence(intermediate) : null);
        return new OCSPResponse(new OCSPResponseStatus(OCSPResponseStatus.SUCCESSFUL),
                new ResponseBytes(OCSPObjectIdentifiers.id_pkix_ocsp_basic,
                        new DEROctetString(basic.getEncoded("DER"))));
    }

    static PrivateKey key() throws Exception {
        var pem = Files.readString(Path.of("../pki/intermediate.key")).replaceAll("-----[^-]+-----|\\s", "");
        return KeyFactory.getInstance("EC").generatePrivate(
                new PKCS8EncodedKeySpec(Base64.getDecoder().decode(pem)));
    }

    static void write(String file, ASN1Object object) throws Exception {
        Files.write(Path.of(file), object.getEncoded("DER"));
    }
}
