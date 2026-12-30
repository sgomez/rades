///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS org.bouncycastle:bcpkix-jdk18on:1.84

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.UnknownStatus;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/** Makes the OCSP responses of `tests/revocation`, with fixed dates; run by hand, the output is committed. */
public class GenerateOcsp {
    private static final Instant OLD = Instant.parse("2026-11-01T00:00:00Z");
    private static final Instant NEW = Instant.parse("2026-12-01T00:00:00Z");
    private static final Instant NEXT = Instant.parse("2027-06-01T00:00:00Z");
    /** Before `responder-expired` expires, on 2026-10-01. */
    private static final Instant BEFORE_EXPIRY = Instant.parse("2026-09-01T00:00:00Z");
    private static final Instant REVOKED = Instant.parse("2026-07-01T00:00:00Z");

    private static final CertificateStatus GOOD = CertificateStatus.GOOD;
    private static final CertificateStatus KEY_COMPROMISE = new RevokedStatus(Date.from(REVOKED), CRLReason.keyCompromise);
    private static final CertificateStatus ON_HOLD = new RevokedStatus(Date.from(REVOKED), CRLReason.certificateHold);

    private static Path dir;

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("usage: GenerateOcsp <revocation cases directory>");
            System.exit(2);
        }
        dir = Path.of(args[0]);
        write("ca-good", "ca", "signer", GOOD, NEW, NEXT);
        write("ca-good-old", "ca", "signer", GOOD, OLD, NEXT);
        write("ca-revoked", "ca", "signer", KEY_COMPROMISE, NEW, NEXT);
        write("ca-on-hold", "ca", "signer", ON_HOLD, NEW, NEXT);
        write("ca-unknown", "ca", "signer", new UnknownStatus(), NEW, NEXT);
        write("ca-other-certificate", "ca", "responder", GOOD, NEW, NEXT);
        write("ca-expired", "ca", "signer", GOOD, OLD, NEW);
        write("ca-no-next-update", "ca", "signer", GOOD, NEW, null);
        write("responder-nocheck-good", "responder-nocheck", "signer", GOOD, NEW, NEXT);
        write("responder-nocheck-revoked", "responder-nocheck", "signer", KEY_COMPROMISE, NEW, NEXT);
        write("responder-good", "responder", "signer", GOOD, NEW, NEXT);
        write("responder-no-purpose-good", "responder-no-purpose", "signer", GOOD, NEW, NEXT);
        write("responder-expired-good", "responder-expired", "signer", GOOD, NEW, NEXT);
        write("responder-expired-good-old", "responder-expired", "signer", GOOD, BEFORE_EXPIRY, NEXT);

        // The signature ends the response, as it has no certificates when the CA signs it.
        byte[] response = Files.readAllBytes(dir.resolve("ca-good.ocsp"));
        response[response.length - 1] ^= 1;
        Files.write(dir.resolve("ca-bad-signature.ocsp"), response);
        System.out.println("wrote the OCSP responses of " + dir);
    }

    /**
     * Writes `name.ocsp`: `signer` says `status` of `subject`, a certificate of `ca`, produced at `thisUpdate`. The CA is named by
     * its subject; a delegated responder, whose certificate the response carries, by its key.
     */
    private static void write(String name, String signer, String subject, CertificateStatus status, Instant thisUpdate,
            Instant nextUpdate) throws Exception {
        boolean delegated = !signer.equals("ca");
        X509CertificateHolder ca = certificate("ca");
        X509CertificateHolder responder = certificate(signer);
        DigestCalculator sha1 = new JcaDigestCalculatorProviderBuilder().build().get(CertificateID.HASH_SHA1);
        BigInteger serial = certificate(subject).getSerialNumber();
        BasicOCSPRespBuilder builder = delegated
                ? new BasicOCSPRespBuilder(responder.getSubjectPublicKeyInfo(), sha1)
                : new BasicOCSPRespBuilder(new org.bouncycastle.cert.ocsp.RespID(ca.getSubject()));
        builder.addResponse(new CertificateID(sha1, ca, serial), status, Date.from(thisUpdate),
                nextUpdate == null ? null : Date.from(nextUpdate), null);
        BasicOCSPResp response = builder.build(deterministic(key(signer)),
                delegated ? new X509CertificateHolder[] {responder} : null, Date.from(thisUpdate));
        Files.write(dir.resolve(name + ".ocsp"), new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, response).getEncoded());
    }

    private static X509CertificateHolder certificate(String name) throws IOException {
        return (X509CertificateHolder) pem(name + ".crt");
    }

    private static PrivateKey key(String name) throws IOException {
        Object key = pem(name + ".key");
        JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
        return key instanceof PEMKeyPair pair
                ? converter.getKeyPair(pair).getPrivate()
                : converter.getPrivateKey((org.bouncycastle.asn1.pkcs.PrivateKeyInfo) key);
    }

    private static Object pem(String file) throws IOException {
        try (PEMParser parser = new PEMParser(Files.newBufferedReader(dir.resolve(file)))) {
            return parser.readObject();
        }
    }

    /** ECDSA with SHA-384 and the nonce of RFC 6979, so that every run writes the same bytes. */
    private static ContentSigner deterministic(PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("SHA384withECDDSA", new BouncyCastleProvider());
        signature.initSign(key);
        var buffer = new java.io.ByteArrayOutputStream();
        return new ContentSigner() {
            @Override
            public AlgorithmIdentifier getAlgorithmIdentifier() {
                return new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA384);
            }

            @Override
            public java.io.OutputStream getOutputStream() {
                return buffer;
            }

            @Override
            public byte[] getSignature() {
                try {
                    signature.update(buffer.toByteArray());
                    return signature.sign();
                } catch (java.security.SignatureException e) {
                    throw new IllegalStateException(e);
                }
            }
        };
    }
}
