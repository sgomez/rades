# Stamps and PDF/A

`pades::Document::pdfa` gives the part and the conformance level that the XMP metadata of the catalog declares, or `None`. It reads the identification schema (`http://www.aiim.org/pdfa/ns/id/`) as elements or as attributes, from metadata with no filter or with `FlateDecode`. Metadata that cannot be read makes the query fail, never the opening or the signature. An encrypted PDF answers `None`, since PDF/A forbids encryption.

rades promises no conformance: a stamp is drawn with Courier, not embedded, and device colour, and the PDF it goes in may have declared none of what those need.

## What veraPDF says

`tests/pdfa/manifest.tsv` holds the verdict of veraPDF (`just oracles`) on a one-page file of each part with a stamp of 160 by 60 points in a new field. Only the stamp changes in each pair of files; the unsigned file passes.

| Stamp | Part 1 (flavour 1b) | Parts 2, 3 (2b, 3b) | Part 4 |
| --- | --- | --- | --- |
| Text | 6.2.3.3-3 (gray), 6.3.4-1 (font not embedded) | 6.2.4.3-4 (gray), 6.2.11.4.1-1 (font not embedded) | 6.2.4.3-4 (gray), 6.2.10.4.1-1 (font not embedded) |
| Rubric only, gray JPEG | 6.2.3.3-3 | 6.2.4.3-4 | 6.2.4.3-4 |
| Rubric only, colour JPEG | 6.2.3.3-1 | 6.2.4.3-2 | 6.2.4.3-2 |

* The text breaks every part twice: its font is not embedded, and its black is `DeviceGray`.
* A rubric breaks only the rule of the device colour space it uses, gray or RGB. The test files have no output intent, which is what lets a device colour space pass.
* An invisible signature breaks part 1 alone, with rule 6.9-2, in a file with no field; it breaks nothing in a file with a signature field that has an appearance.
