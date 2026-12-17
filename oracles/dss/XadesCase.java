import eu.europa.esig.dss.enumerations.CommitmentType;
import eu.europa.esig.dss.enumerations.MimeType;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.model.Policy;
import java.util.List;

/** A signed object: DSS names the reference of a detached one by `name`, and sees only its digest when `digestOnly`. */
record Doc(String name, byte[] content, MimeType mimeType, boolean digestOnly) {}

/** `form` is null but for enveloped, `alone` or `open`, whose content is canonicalized with `contentC14n`. */
record Case(String name, SignaturePackaging packaging, List<Doc> documents, SignatureAlgorithm algorithm,
        String c14n, List<CommitmentType> commitments, Policy policy, String form, String contentC14n, boolean placeAndRoles, boolean manifest,
        String contentTimeStamp) {
    Case(String name, SignaturePackaging packaging, List<Doc> documents, SignatureAlgorithm algorithm, String c14n) {
        this(name, packaging, documents, algorithm, c14n, List.of(), null, null, null, false, false, null);
    }

    Case(String name, SignaturePackaging packaging, List<Doc> documents, SignatureAlgorithm algorithm,
            String c14n, List<CommitmentType> commitments) {
        this(name, packaging, documents, algorithm, c14n, commitments, null, null, null, false, false, null);
    }

    Case(String name, SignaturePackaging packaging, List<Doc> documents, SignatureAlgorithm algorithm,
            String c14n, String form, String contentC14n) {
        this(name, packaging, documents, algorithm, c14n, List.of(), null, form, contentC14n, false, false, null);
    }

    Case(String name, byte[] content, MimeType mimeType, SignatureAlgorithm algorithm, String c14n, Policy policy) {
        this(name, SignaturePackaging.ENVELOPING, List.of(new Doc(name, content, mimeType, false)), algorithm,
                c14n, List.of(), policy, null, null, false, false, null);
    }

    Case(String name, SignaturePackaging packaging, List<Doc> documents, SignatureAlgorithm algorithm,
            String c14n, boolean placeAndRoles) {
        this(name, packaging, documents, algorithm, c14n, List.of(), null, null, null, placeAndRoles, false, null);
    }

    static Case manifest(String name, List<Doc> documents, SignatureAlgorithm algorithm, String c14n) {
        return new Case(name, SignaturePackaging.ENVELOPING, documents, algorithm, c14n, List.of(), null, null, null,
                false, true, null);
    }

    static Case stamped(String name, List<Doc> docs, SignatureAlgorithm alg, String c14n, String stamp) {
        return new Case(name, SignaturePackaging.ENVELOPING, docs, alg, c14n, List.of(), null, null, null, false, false,
                stamp);
    }

    Case(String name, byte[] content, MimeType mimeType, SignatureAlgorithm algorithm, String c14n) {
        this(name, SignaturePackaging.ENVELOPING, List.of(new Doc(name, content, mimeType, false)), algorithm, c14n);
    }
}
