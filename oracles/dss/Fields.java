import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.spi.DSSUtils;
import java.util.Map;
import java.util.TreeMap;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.util.encoders.Hex;

/** The fields of a CMS signature, by name, to compare two of them. */
class Fields {
    /** Every field of the signature but the value itself, which covers the attributes that differ. */
    static Map<String, String> of(byte[] cms) throws Exception {
        Map<String, String> fields = new TreeMap<>();
        ContentInfo info = ContentInfo.getInstance(cms);
        SignedData data = SignedData.getInstance(info.getContent());
        fields.put("contentType", info.getContentType().getId());
        fields.put("version", data.getVersion().toString());
        fields.put("digestAlgorithms", hex(data.getDigestAlgorithms()));
        fields.put("eContentType", data.getEncapContentInfo().getContentType().getId());
        put(fields, "eContent", data.getEncapContentInfo().getContent());
        members(fields, "certificate", data.getCertificates());
        members(fields, "crl", data.getCRLs());
        fields.put("signerInfos", String.valueOf(data.getSignerInfos().size()));
        for (ASN1Encodable element : data.getSignerInfos()) {
            signer(fields, SignerInfo.getInstance(element), "");
        }
        return fields;
    }

    /** The fields of one signer, each ending in `@` and the serial number of its certificate, then the signer it covers. */
    private static void signer(Map<String, String> fields, SignerInfo signer, String covered) throws Exception {
        String of = " @" + IssuerAndSerialNumber.getInstance(signer.getSID().getId()).getSerialNumber() + covered;
        fields.put("signer version" + of, signer.getVersion().toString());
        fields.put("signer sid" + of, hex(signer.getSID()));
        fields.put("signer digestAlgorithm" + of, hex(signer.getDigestAlgorithm()));
        fields.put("signer signatureAlgorithm" + of, hex(signer.getDigestEncryptionAlgorithm()));
        for (ASN1Encodable element : signer.getAuthenticatedAttributes()) {
            Attribute attribute = Attribute.getInstance(element);
            String previous = fields.put("signedAttrs " + attribute.getAttrType().getId() + of, hex(attribute.getAttrValues()));
            if (previous != null) {
                throw new IllegalStateException("repeated attribute " + attribute.getAttrType());
            }
        }
        if (signer.getUnauthenticatedAttributes() == null) {
            return;
        }
        for (ASN1Encodable element : signer.getUnauthenticatedAttributes()) {
            Attribute attribute = Attribute.getInstance(element);
            if (attribute.getAttrType().equals(CMSAttributes.counterSignature)) {
                for (ASN1Encodable value : attribute.getAttrValues()) {
                    signer(fields, SignerInfo.getInstance(value), of);
                }
            } else {
                fields.merge("unsignedAttrs " + attribute.getAttrType().getId() + of, hex(attribute.getAttrValues()),
                        (a, b) -> a.compareTo(b) < 0 ? a + " " + b : b + " " + a);
            }
        }
    }

    private static void members(Map<String, String> fields, String name, ASN1Set set) throws Exception {
        if (set != null) {
            for (ASN1Encodable element : set) {
                fields.put(name + " " + Hex.toHexString(DSSUtils.digest(DigestAlgorithm.SHA256,
                        element.toASN1Primitive().getEncoded(ASN1Encoding.DER))), "present");
            }
        }
    }

    private static void put(Map<String, String> fields, String name, ASN1Encodable value) throws Exception {
        if (value != null) {
            fields.put(name, hex(value));
        }
    }

    private static String hex(ASN1Encodable value) throws Exception {
        return Hex.toHexString(value.toASN1Primitive().getEncoded(ASN1Encoding.DER));
    }
}
