import eu.europa.esig.dss.enumerations.VisualSignatureRotation;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.SignatureFieldParameters;
import eu.europa.esig.dss.pades.SignatureImageTextParameters;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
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
                try {
                    parameters.getImageParameters().setImage(new InMemoryDocument(Files.readAllBytes(jpegs.resolve(image + ".jpg"))));
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
        };
    }
}
