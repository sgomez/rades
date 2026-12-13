///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17+
//DEPS org.apache.pdfbox:pdfbox:3.0.8
//DEPS org.slf4j:slf4j-nop:2.0.17

import java.awt.Color;
import java.awt.image.BufferedImage;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import javax.imageio.ImageIO;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.rendering.PDFRenderer;

/** Every page of each `<pdf>` or `<pdf>=<password>`, side by side in one PNG for each. */
public class Render {
    public static void main(String[] args) throws Exception {
        Path out = Files.createDirectories(Path.of(args[0]));
        for (String argument : List.of(args).subList(1, args.length)) {
            String[] parts = argument.split("=");
            Path file = Path.of(parts[0]);
            try (PDDocument document = Loader.loadPDF(file.toFile(), parts.length > 1 ? parts[1] : "")) {
                PDFRenderer renderer = new PDFRenderer(document);
                BufferedImage[] pages = new BufferedImage[document.getNumberOfPages()];
                int width = 0, height = 0;
                for (int i = 0; i < pages.length; i++) {
                    pages[i] = renderer.renderImageWithDPI(i, 110);
                    width += pages[i].getWidth() + 10;
                    height = Math.max(height, pages[i].getHeight());
                }
                BufferedImage sheet = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
                var pen = sheet.createGraphics();
                pen.setColor(Color.DARK_GRAY);
                pen.fillRect(0, 0, width, height);
                int x = 0;
                for (BufferedImage page : pages) {
                    pen.drawImage(page, x, 0, null);
                    x += page.getWidth() + 10;
                }
                String name = file.getFileName().toString().replace(".pdf", ".png");
                ImageIO.write(sheet, "png", out.resolve(name).toFile());
            }
        }
        System.exit(0);
    }
}
