use super::is_archive_manifest;

#[test]
fn only_an_archive_manifest_right_in_meta_inf_is_one() {
    for (name, is_one) in [
        ("META-INF/ASiCArchiveManifest.xml", true),
        ("meta-inf/asicarchivemanifest001.XML", true),
        ("META-INF/ASiCManifest.xml", false),
        ("META-INF/ASiCArchiveManifest.p7s", false),
        ("META-INF/old/ASiCArchiveManifest.xml", false),
        ("META-INF/ASiCArchiveManifest/a.xml", false),
        ("ASiCArchiveManifest.xml", false),
    ] {
        assert_eq!(is_archive_manifest(name), is_one, "{name}");
    }
}
