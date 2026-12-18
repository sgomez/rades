# A private ZIP engine that rewrites the whole archive

ASiC needs to read and write ZIP files, and ADR-0001 rules out a ZIP crate. We write a private module that reads a whole archive from memory through its central directory and writes every change as a new archive: `mimetype` again, first and stored, and every other entry rades did not write copied byte for byte, local header and compressed data, never recompressed. Unlike PDF (ADR-0003) and XML (ADR-0004), appending is not the safe path here: an archive with a stale central directory or data left behind is refused by some readers, and `mimetype` must come first.

## Consequences

- `asic::Container` is the only public face. Entries, headers and extra fields are not public: rades is not a ZIP library.
- What a signature covers is the entry's uncompressed bytes, so copying the compressed data unchanged keeps every existing signature intact.
- The reader follows the central directory, takes the end record whose directory ends where it starts, and accepts data descriptors, ZIP64 and a late or deflated `mimetype`. What it cannot represent (encryption, several disks, other methods, overlapping or uncovered bytes) is an error; what it reads but would not create is a deviation.
- The writer deflates with sizes in the local header, no data descriptors and no comments, ZIP64 only when needed, so the output is reproducible. A foreign archive comment is kept.
- Fixed limits on entry count and compression ratio turn a hostile archive into an error. They are not options.

## Considered Options

- **Appending a new entry and a new central directory.** Rejected: it leaves stale data that some readers refuse, and cannot fix a `mimetype` that is not first.
- **Reading local headers as a stream.** Rejected: it breaks on data descriptors, which 60 of the 70 DSS containers in scope use.
- **Requiring `mimetype` first and stored when reading.** Rejected: it refuses 51 of those 70.
- **Recompressing the entries rades copies.** Rejected: another deflater gives other bytes, and nothing asks for it.
