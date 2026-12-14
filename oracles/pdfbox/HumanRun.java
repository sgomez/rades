///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS org.apache.pdfbox:pdfbox:3.0.8
//DEPS org.slf4j:slf4j-nop:2.0.17

import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.imageio.ImageIO;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.rendering.PDFRenderer;

/**
 * Gathers for a person what no oracle judges: in `vectors`, one golden vector of each kind, to upload to the conformance
 * checker and to open in a reader; in `images`, the pages of every PDF with a stamp. `index.tsv` has the kinds and passwords.
 */
public class HumanRun {
    private record Vector(String kind, String file) {}

    private static final List<Vector> VECTORS = List.of(
            new Vector("text", "pades/bb-stamp-0.pdf"),
            new Vector("rubric", "pades/bb-rubric-0.pdf"),
            new Vector("text and rubric", "pades/bb-rubric-text-0.pdf"),
            new Vector("turned page", "pades/bb-rubric-text-90.pdf"),
            new Vector("several pages", "pades-copies/new-field.pdf"),
            new Vector("existing field", "pades/bb-stamp-field-0.pdf"),
            new Vector("existing field and several pages", "pades-copies/existing-field.pdf"),
            new Vector("certification with a stamp", "pades-copies/certified-2.pdf"),
            new Vector("visible over signed, with a document time stamp", "pades-copies/bt-doc-signed-then-copies.pdf"),
            new Vector("encrypted with RC4 of 40 bits", "pades-copies/encrypted-stamp-rc4-40.pdf"),
            new Vector("encrypted with RC4 of 40 bits, revision 3", "pades-copies/encrypted-stamp-rc4-40-r3.pdf"),
            new Vector("encrypted with RC4 of 64 bits", "pades-copies/encrypted-stamp-rc4-64.pdf"),
            new Vector("encrypted with RC4 of 128 bits", "pades-copies/encrypted-stamp-rc4-128.pdf"),
            new Vector("encrypted with RC4, revision 4", "pades-copies/encrypted-stamp-v4-rc4-128-clear-metadata.pdf"),
            new Vector("encrypted with AES-128", "pades-copies/encrypted-stamp-aes-128.pdf"),
            new Vector("encrypted with AES-256", "pades-copies/encrypted-stamp-aes-256.pdf"),
            new Vector("encrypted, with a signature time stamp", "pades-copies/bt-encrypted-stamp-aes-128.pdf"),
            new Vector("encrypted, with a document time stamp", "pades-copies/bt-doc-encrypted-aes-128-signed-then-copies.pdf"));

    private static final int DPI = 150;
    private static final int GAP = 10;

    public static void main(String[] args) throws Exception {
        if (args.length != 2) {
            System.err.println("usage: HumanRun <tests directory> <output directory>");
            System.exit(2);
        }
        Path tests = Path.of(args[0]);
        Path vectors = Files.createDirectories(Path.of(args[1]).resolve("vectors"));
        Path images = Files.createDirectories(Path.of(args[1]).resolve("images"));
        Map<Path, String> passwords = new HashMap<>();
        List<Path> stamped = new ArrayList<>();
        for (String name : List.of("pades", "pades-copies")) {
            Path dir = tests.resolve(name);
            for (String line : manifest(dir)) {
                String[] entry = line.trim().split("\\s+");
                if (entry[0].equals("#password")) {
                    passwords.put(dir.resolve(entry[1]), entry[2]);
                } else if (line.contains("\tTOTAL_PASSED\t") && (name.equals("pades-copies") || line.matches("bb-(stamp|rubric)-.*"))) {
                    stamped.add(dir.resolve(entry[0]));
                }
            }
        }
        List<String> index = new ArrayList<>(List.of("file\tkind\tpassword"));
        for (Vector vector : VECTORS) {
            Path file = tests.resolve(vector.file());
            Files.copy(file, vectors.resolve(file.getFileName()), StandardCopyOption.REPLACE_EXISTING);
            index.add(file.getFileName() + "\t" + vector.kind() + "\t" + passwords.getOrDefault(file, ""));
        }
        Files.write(vectors.resolve("index.tsv"), index);
        for (Path file : stamped) {
            String image = file.getFileName().toString().replace(".pdf", ".png");
            try (PDDocument document = Loader.loadPDF(file.toFile(), passwords.getOrDefault(file, ""))) {
                ImageIO.write(pages(document), "png", images.resolve(image).toFile());
            }
        }
        System.out.println(VECTORS.size() + " vectors in " + vectors + " and " + stamped.size() + " images in " + images);
        System.exit(0);
    }

    /** Every page, side by side. */
    private static BufferedImage pages(PDDocument document) throws IOException {
        PDFRenderer renderer = new PDFRenderer(document);
        List<BufferedImage> pages = new ArrayList<>();
        for (int i = 0; i < document.getNumberOfPages(); i++) {
            pages.add(renderer.renderImageWithDPI(i, DPI));
        }
        int width = pages.stream().mapToInt(page -> page.getWidth() + GAP).sum() - GAP;
        int height = pages.stream().mapToInt(BufferedImage::getHeight).max().orElseThrow();
        BufferedImage sheet = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        Graphics2D pen = sheet.createGraphics();
        pen.setColor(Color.DARK_GRAY);
        pen.fillRect(0, 0, width, height);
        int x = 0;
        for (BufferedImage page : pages) {
            pen.drawImage(page, x, 0, null);
            x += page.getWidth() + GAP;
        }
        pen.dispose();
        return sheet;
    }

    /** The lines of every `manifest*.tsv` of `dir`. */
    private static List<String> manifest(Path dir) throws IOException {
        List<String> lines = new ArrayList<>();
        try (Stream<Path> files = Files.list(dir)) {
            for (Path file : files.filter(f -> f.getFileName().toString().matches("manifest.*\\.tsv")).sorted().toList()) {
                lines.addAll(Files.readAllLines(file));
            }
        }
        return lines;
    }
}
