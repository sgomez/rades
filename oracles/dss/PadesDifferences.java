import java.util.List;
import org.bouncycastle.asn1.cms.CMSAttributes;

/** The differences with DSS that `ComparePades` accepts, whatever the case. */
class PadesDifferences {
    /** What each side has in a field, as regular expressions, and why. */
    private record Expected(String field, String dss, String rades, String reason) {}

    private static final List<Expected> EXPECTED = List.of(
            new Expected("field /AP", "\\[/N ref \\[/BBox .+/BaseFont /PTSerif-Regular, .+\\]\\]",
                    "\\[/N ref \\[/BBox .+, /Resources \\[/Font \\[/F ref \\[/BaseFont /Courier, /Encoding /WinAnsiEncoding, /Subtype /Type1, "
                            + "/Type /Font\\]\\]\\], /Subtype /Form, /Type /XObject\\]\\]",
                    "DSS embeds a font and draws with one of its own; rades uses Courier, which every reader has"),
            new Expected("field /AP", "\\[/N ref \\[/BBox .+\\]\\]",
                    "\\[/N ref \\[/BBox .+, /Resources \\[(/Font \\[.+\\], )?/XObject \\[/Im ref \\[/BitsPerComponent 8\\.0, .+"
                            + "/Subtype /Form, /Type /XObject\\]\\]",
                    "DSS draws the rubric with a form and a scaling of its own; rades draws the JPEG as it comes"),
            new Expected("dictionary /V", "absent", "1\\.0",
                    "next to /Reference, ISO 32000-1, table 252, uses it so that no validator ignores the certification or the lock"),
            new Expected("dictionary /Reference", "\\[\\[/Data ref catalog, /TransformMethod /FieldMDP, .+\\], /Type /SigRef\\]\\]",
                    "\\[\\[/TransformMethod /DocMDP, .+\\], /Type /SigRef\\], "
                            + "\\[/Data ref catalog, /TransformMethod /FieldMDP, .+\\], /Type /SigRef\\]\\]",
                    "certifying in a field with a /Lock, DSS overwrites its DocMDP with the FieldMDP; "
                            + "/Perms needs the DocMDP, ISO 32000-1, section 12.8.4"),
            new Expected("dictionary /M", "\\(D:20261021120000\\+00'00'\\)", "\\(D:20261021120000Z\\)",
                    "two ways to write UTC in ISO 32000-1, section 7.9.4"),
            new Expected("field /AP", "ref \\[/N ref \\[/BBox \\[0.0, 0.0, 0.0, 0.0\\], /Length 0.0, .*", "absent",
                    "an empty appearance, which an invisible field does not need"),
            new Expected("field /Rect", "\\[0\\.0, 0\\.0, 0\\.0, 0\\.0\\]", "\\[[0-9., ]+\\]",
                    "DSS makes the field invisible; rades keeps the field of the form's author as it was"),
            new Expected("field /Rect", "\\[0\\.0, 0\\.0, 0\\.0, 0\\.0\\]", "absent",
                    "DSS gives a rectangle to a field that has none; rades keeps the field of the form's author as it was"),
            new Expected("field /Kids", "\\[ref \\[/AP \\[/N ref \\[/BBox .+/BaseFont /PTSerif-Regular, .+\\]\\]",
                    "\\[ref \\[/AP \\[/N ref \\[/BBox .+/BaseFont /Courier, .+\\]\\]",
                    "the appearance is in the widget, and DSS draws it with an embedded font of its own"),
            new Expected("field /Kids",
                    "\\[ref \\[/AP ref \\[/N ref \\[/BBox \\[0\\.0, 0\\.0, 0\\.0, 0\\.0\\], /Length 0\\.0, /Subtype /Form, "
                            + "/Type /XObject\\]\\], /F 4\\.0, /P ref page 0, /Parent ref field \\(Sign\\), "
                            + "/Rect \\[0\\.0, 0\\.0, 0\\.0, 0\\.0\\], /Subtype /Widget, /Type /Annot\\]\\]",
                    "\\[ref \\[/F 4\\.0, /P ref page 0, /Parent ref field \\(Sign\\), "
                            + "/Rect \\[10\\.0, 20\\.0, 110\\.0, 70\\.0\\], /Subtype /Widget, /Type /Annot\\]\\]",
                    "DSS gives the widget of the field an empty appearance and a zero rectangle; rades keeps the widget as it was"),
            new Expected("cms signedAttrs " + CMSAttributes.cmsAlgorithmProtect.getId(), "[0-9a-f]+", "absent",
                    "EN 319 142-1, section 6.3, forbids cms-algorithm-protection"),
            new Expected("catalog /Extensions", "absent", "\\[/ADBE \\[/BaseVersion /1.7, /ExtensionLevel 8.0\\]\\]",
                    "DSS reads the version of the header, 1.4; rades the later one of the catalog, 1.7"),
            new Expected("catalog /Extensions", "\\[/ADBE \\[/BaseVersion /1.7, /ExtensionLevel 8.0\\], /ESIC .*",
                    "\\[/ESIC .*", "rades leaves a file that declares /ESIC alone; DSS adds /ADBE level 8 next to it"));

    static boolean accepted(String field, String dss, String rades) {
        return EXPECTED.stream().anyMatch(e -> e.field().equals(field) && dss.matches(e.dss()) && rades.matches(e.rades()));
    }
}
