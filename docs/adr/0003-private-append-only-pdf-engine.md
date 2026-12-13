# A private PDF engine that only appends

PAdES needs to read and write PDFs, and ADR-0001 rules out a PDF crate. We write the least that signing needs: a private module that reads a whole file from memory, refuses a damaged one, and only ever appends a revision. Rewriting a file would break the signatures it already has, and rebuilding a damaged one means guessing which content the signer saw.

## Consequences

- `pades::Document` opens a PDF once and gives both its facts and the signing operations. The objects underneath are not public: rades is not a PDF library.
- The revision uses the same kind of cross-reference section as the newest one, with its objects uncompressed, so the output needs no compressor and is reproducible.
- The one write that is not an append is filling reserved space. Adding a signature time stamp to a finished signature does it too, and is refused when a later signature or document time stamp covers those bytes.
- Signing takes about twice the size of the file in memory: the caller's bytes and the pending signature's copy, which becomes the result.
- Fixed limits on decompressed size, nesting and object count turn a hostile file into an error. They are not options.

## Considered Options

- **Rebuilding damaged files, as PDFBox and OpenPDF do.** Rejected: of DSS's 245 distinct test PDFs it gains 5, and the two libraries disagree on 2 of them.
- **Classic cross-reference tables first, streams later.** Rejected: it opens 133 of those files, against 230.
- **Free functions over bytes, as in CAdES.** Rejected: each call would parse the file again, and a caller reads the facts before signing.
- **Returning only the new revision.** Rejected for now: it saves the copy, but a caller who appends it to other bytes gets a broken signature. It can be added later.
- **Reading from disk in pieces.** Rejected: it complicates the whole reader for files larger than the ones rFirma signs.
