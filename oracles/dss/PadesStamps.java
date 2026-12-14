import eu.europa.esig.dss.enumerations.CertificationPermission;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.VisualSignatureRotation;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.SignatureFieldParameters;
import eu.europa.esig.dss.pades.SignatureImageTextParameters;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/** The visible signatures of `ComparePades`, in the boxes of `tests/pades_stamp.rs` and `tests/pades_rubric.rs`. */
class PadesStamps {
    /** The directory of the JPEG rubrics, set by `main` before any case signs. */
    static Path jpegs;

    /** Left, top, width and height from the upper left corner of the page once turned, at 0, 90, 180 and 270. */
    private static final float[][] BOXES = {{20, 190, 160, 80}, {30, 20, 80, 160}, {20, 30, 160, 80}, {190, 20, 80, 160}};

    /** The text of the stamps, if asked, and the JPEG `image` of `jpegs`, if any, in the box of that rotation. */
    static Consumer<PAdESSignatureParameters> rubric(String image, boolean text, int rotation) {
        return parameters -> {
            if (text) {
                SignatureImageTextParameters parts = new SignatureImageTextParameters();
                parts.setText("Firmado por: Iñigo Núñez Ávila\nFecha: 21/10/2026\n“Visto bueno” – 100 €");
                parameters.getImageParameters().setTextParameters(parts);
            }
            SignatureFieldParameters field = parameters.getImageParameters().getFieldParameters();
            float[] box = BOXES[rotation];
            field.setPage(2);
            field.setOriginX(box[0]);
            field.setOriginY(box[1]);
            field.setWidth(box[2]);
            field.setHeight(box[3]);
            field.setRotation(VisualSignatureRotation.AUTOMATIC);
            if (image != null) {
                parameters.getImageParameters().setImage(jpeg(image));
            }
        };
    }

    /** The visible signatures of `tests/pades` that DSS can make. */
    static List<ComparePades.Case> cases() {
        // The box of `tests/pades_stamp.rs`, from the upper left corner of the page once turned.
        List<ComparePades.Case> cases = new ArrayList<>(List.of(
                ComparePades.rsa("bb-stamp-0", rubric(null, true, 0)),
                ComparePades.rsa("bb-stamp-90", rubric(null, true, 1)),
                ComparePades.rsa("bb-stamp-180", rubric(null, true, 2)),
                ComparePades.rsa("bb-stamp-270", rubric(null, true, 3)),
                existingStamp("bb-stamp-field-0"),
                existingStamp("bb-stamp-field-90"),
                existingStamp("bb-stamp-field-180"),
                existingStamp("bb-stamp-field-270"),
                existingStamp("bb-stamp-field-kid")));
        // The rubric alone is `gray.jpg` and the one with a text, `rgb.jpg`.
        for (int i = 0; i < 4; i++) {
            int rotate = 90 * i;
            cases.add(ComparePades.rsa("bb-rubric-" + rotate, rubric("gray", false, i)));
            cases.add(ComparePades.rsa("bb-rubric-text-" + rotate, rubric("rgb", true, i)));
        }
        return cases;
    }

    /** The field `Approval` takes the text of `tests/pades_stamp.rs` in the box it already has. */
    private static ComparePades.Case existingStamp(String name) {
        return new ComparePades.Case(name, SignatureAlgorithm.RSA_SHA256, "signer-rsa", p -> {
            SignatureImageTextParameters text = new SignatureImageTextParameters();
            text.setText("Ana");
            p.getImageParameters().setTextParameters(text);
        }, null, "Approval");
    }

    /** Those of `tests/pades-copies`. DSS makes no stamp copies, which are not in the fields compared: only the signature is. */
    static List<ComparePades.Case> withCopies() {
        List<ComparePades.Case> cases = new ArrayList<>(List.of(
                ComparePades.rsa("new-field", PadesStamps::firstPage),
                approval("existing-field", SignatureAlgorithm.RSA_SHA256, "signer-rsa", true),
                approval("encrypted-existing-field", SignatureAlgorithm.RSA_SHA256, "signer-rsa", true),
                approval("new-field-then-existing-field", SignatureAlgorithm.ECDSA_SHA256, "signer-ecdsa", false),
                approval("certified-3-then-copies", SignatureAlgorithm.ECDSA_SHA256, "signer-ecdsa", false)));
        for (CertificationPermission permission : CertificationPermission.values()) {
            cases.add(ComparePades.rsa("certified-" + permission.getCode(), p -> {
                firstPage(p);
                p.setPermission(permission);
            }));
        }
        return cases;
    }

    /** The stamp in a new field in the first page, from its upper left corner. */
    private static void firstPage(PAdESSignatureParameters parameters) {
        fill(parameters, true);
        SignatureFieldParameters field = parameters.getImageParameters().getFieldParameters();
        field.setPage(1);
        field.setOriginX(20);
        field.setOriginY(140);
        field.setWidth(160);
        field.setHeight(60);
    }

    private static ComparePades.Case approval(String name, SignatureAlgorithm algorithm, String signer, boolean rubric) {
        return new ComparePades.Case(name, algorithm, signer, p -> fill(p, rubric), null, "Approval");
    }

    private static void fill(PAdESSignatureParameters parameters, boolean rubric) {
        SignatureImageTextParameters text = new SignatureImageTextParameters();
        text.setText("Firmado por: Iñigo Núñez\nFecha: 21/10/2026");
        parameters.getImageParameters().setTextParameters(text);
        if (rubric) {
            parameters.getImageParameters().setImage(jpeg("rgb"));
        }
    }

    private static InMemoryDocument jpeg(String name) {
        try {
            return new InMemoryDocument(Files.readAllBytes(jpegs.resolve(name + ".jpg")));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
