import eu.europa.esig.dss.enumerations.CommitmentType;
import eu.europa.esig.dss.enumerations.CommitmentTypeEnum;
import eu.europa.esig.dss.model.CommonCommitmentType;
import java.util.List;

/** The commitments of `tests/integration/dss_xades_commitment_objects.rs`; DSS names a reference `r-<id>-<n>`. */
class XadesCommitments {
    static List<CommitmentType> objects(String id) {
        return List.of(
                scoped(CommitmentTypeEnum.ProofOfOrigin, "#r-" + id + "-2"),
                scoped(CommitmentTypeEnum.ProofOfReceipt, "#r-" + id + "-2", "#r-" + id + "-1"),
                CommitmentTypeEnum.ProofOfSender);
    }

    private static CommitmentType scoped(CommitmentTypeEnum type, String... objects) {
        CommonCommitmentType scoped = new CommonCommitmentType();
        scoped.setUri(type.getUri());
        scoped.setSignedDataObjects(objects);
        return scoped;
    }
}
