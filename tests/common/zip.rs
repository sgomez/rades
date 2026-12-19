//! ZIP archives built by hand (APPNOTE 6.3.3), sound or hostile, to feed `Container::open`.

const UTF8: u16 = 1 << 11;
const DESCRIPTOR: u16 = 1 << 3;
const MAX32: u32 = 0xFFFF_FFFF;

/// CRC-32 bit by bit (APPNOTE 4.4.7), apart from the crate's table.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// How a data descriptor follows an entry's data.
#[derive(Debug, Clone, Copy)]
pub struct Descriptor {
    /// Whether it starts with `PK\x07\x08`.
    pub signature: bool,
    /// Which of CRC-32, compressed size and size the local header zeroes.
    pub zeroed: [bool; 3],
}

impl Descriptor {
    pub const ALL_ZERO: Self = Self {
        signature: true,
        zeroed: [true; 3],
    };
}

/// One entry, with every field a test may want to break.
#[derive(Debug, Clone)]
pub struct Item {
    pub name: Vec<u8>,
    pub flags: u16,
    pub method: u16,
    /// The bytes as stored, compressed or not.
    pub data: Vec<u8>,
    pub size: u64,
    pub crc: u32,
    pub local_extra: Vec<u8>,
    pub central_extra: Vec<u8>,
    pub comment: Vec<u8>,
    pub descriptor: Option<Descriptor>,
    /// Where an earlier record already holds its local header, which is then not written.
    pub at: Option<u64>,
    /// The disk its entry starts on, put in the ZIP64 field of its central record.
    pub disk: Option<u32>,
}

impl Item {
    pub fn stored(name: &str, content: &[u8]) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            flags: UTF8,
            method: 0,
            data: content.to_vec(),
            size: content.len() as u64,
            crc: crc32(content),
            local_extra: Vec::new(),
            central_extra: Vec::new(),
            comment: Vec::new(),
            descriptor: None,
            at: None,
            disk: None,
        }
    }

    pub fn deflated(name: &str, content: &[u8]) -> Self {
        Self {
            method: 8,
            data: miniz_oxide::deflate::compress_to_vec(content, 6),
            ..Self::stored(name, content)
        }
    }

    /// A name in code page 437, without the UTF-8 flag.
    pub fn cp437(mut self, name: &[u8]) -> Self {
        self.name = name.to_vec();
        self.flags &= !UTF8;
        self
    }

    pub fn described(mut self, descriptor: Descriptor) -> Self {
        self.descriptor = Some(descriptor);
        self.flags |= DESCRIPTOR;
        self
    }
}

/// An archive of `items`, in this order, with what follows them.
#[derive(Debug, Clone, Default)]
pub struct Zip {
    pub items: Vec<Item>,
    pub comment: Vec<u8>,
    /// ZIP64 sizes, offsets and end records for every entry.
    pub zip64: bool,
    /// Whether, with `zip64`, the local headers still have 32-bit sizes and no ZIP64 field.
    pub local32: bool,
    /// The number of this disk in the end record.
    pub disk: u16,
    /// Bytes between the last entry and the central directory.
    pub gap: Vec<u8>,
}

/// An archive and where each of its records starts.
pub struct Built {
    pub bytes: Vec<u8>,
    pub locals: Vec<usize>,
    pub central: usize,
    pub end: usize,
}

fn u16le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn u64le(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn narrow(value: u64) -> u32 {
    u32::try_from(value).unwrap()
}

fn len16(bytes: &[u8]) -> u16 {
    u16::try_from(bytes.len()).unwrap()
}

impl Zip {
    pub fn new(items: Vec<Item>) -> Self {
        Self {
            items,
            ..Self::default()
        }
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.build().bytes
    }

    pub fn build(&self) -> Built {
        let mut out = Vec::new();
        let mut locals = Vec::new();
        for item in &self.items {
            if let Some(at) = item.at {
                locals.push(usize::try_from(at).unwrap());
            } else {
                locals.push(out.len());
                self.local(&mut out, item);
            }
        }
        out.extend_from_slice(&self.gap);
        let central = out.len();
        for (item, &offset) in self.items.iter().zip(&locals) {
            self.central(&mut out, item, offset as u64);
        }
        let size = (out.len() - central) as u64;
        let count = self.items.len() as u64;
        if self.zip64 {
            let record = out.len() as u64;
            u32le(&mut out, 0x0606_4b50);
            u64le(&mut out, 44);
            u16le(&mut out, 45);
            u16le(&mut out, 45);
            u32le(&mut out, u32::from(self.disk));
            u32le(&mut out, 0);
            u64le(&mut out, count);
            u64le(&mut out, count);
            u64le(&mut out, size);
            u64le(&mut out, central as u64);
            u32le(&mut out, 0x0706_4b50);
            u32le(&mut out, 0);
            u64le(&mut out, record);
            u32le(&mut out, 1);
        }
        let end = out.len();
        u32le(&mut out, 0x0605_4b50);
        u16le(&mut out, self.disk);
        u16le(&mut out, 0);
        let (count16, size32, start32) = if self.zip64 {
            (0xFFFF, MAX32, MAX32)
        } else {
            (
                u16::try_from(count).unwrap(),
                narrow(size),
                narrow(central as u64),
            )
        };
        u16le(&mut out, count16);
        u16le(&mut out, count16);
        u32le(&mut out, size32);
        u32le(&mut out, start32);
        u16le(&mut out, len16(&self.comment));
        out.extend_from_slice(&self.comment);
        Built {
            bytes: out,
            locals,
            central,
            end,
        }
    }

    fn local(&self, out: &mut Vec<u8>, item: &Item) {
        let compressed = item.data.len() as u64;
        let zeroed = item.descriptor.map_or([false; 3], |d| d.zeroed);
        let local64 = self.zip64 && !self.local32;
        let mut extra = Vec::new();
        if local64 {
            u16le(&mut extra, 1);
            u16le(&mut extra, 16);
            u64le(&mut extra, if zeroed[2] { 0 } else { item.size });
            u64le(&mut extra, if zeroed[1] { 0 } else { compressed });
        }
        extra.extend_from_slice(&item.local_extra);
        u32le(out, 0x0403_4b50);
        u16le(out, if self.zip64 { 45 } else { 20 });
        u16le(out, item.flags);
        u16le(out, item.method);
        u32le(out, 0);
        u32le(out, if zeroed[0] { 0 } else { item.crc });
        let (compressed32, size32) = match (local64, zeroed) {
            (true, _) => (MAX32, MAX32),
            (false, [_, c, s]) => (
                if c { 0 } else { narrow(compressed) },
                if s { 0 } else { narrow(item.size) },
            ),
        };
        u32le(out, compressed32);
        u32le(out, size32);
        u16le(out, len16(&item.name));
        u16le(out, len16(&extra));
        out.extend_from_slice(&item.name);
        out.extend_from_slice(&extra);
        out.extend_from_slice(&item.data);
        if let Some(descriptor) = item.descriptor {
            if descriptor.signature {
                u32le(out, 0x0807_4b50);
            }
            u32le(out, item.crc);
            if self.zip64 {
                u64le(out, compressed);
                u64le(out, item.size);
            } else {
                u32le(out, narrow(compressed));
                u32le(out, narrow(item.size));
            }
        }
    }

    fn central(&self, out: &mut Vec<u8>, item: &Item, offset: u64) {
        let compressed = item.data.len() as u64;
        let mut zip64 = Vec::new();
        if self.zip64 {
            u64le(&mut zip64, item.size);
            u64le(&mut zip64, compressed);
            u64le(&mut zip64, offset);
        }
        if let Some(disk) = item.disk {
            u32le(&mut zip64, disk);
        }
        let mut extra = Vec::new();
        if !zip64.is_empty() {
            u16le(&mut extra, 1);
            u16le(&mut extra, len16(&zip64));
            extra.extend_from_slice(&zip64);
        }
        extra.extend_from_slice(&item.central_extra);
        u32le(out, 0x0201_4b50);
        u16le(out, 0x031E);
        u16le(out, if self.zip64 { 45 } else { 20 });
        u16le(out, item.flags);
        u16le(out, item.method);
        u32le(out, 0);
        u32le(out, item.crc);
        if self.zip64 {
            u32le(out, MAX32);
            u32le(out, MAX32);
        } else {
            u32le(out, narrow(compressed));
            u32le(out, narrow(item.size));
        }
        u16le(out, len16(&item.name));
        u16le(out, len16(&extra));
        u16le(out, len16(&item.comment));
        u16le(out, if item.disk.is_some() { 0xFFFF } else { 0 });
        u16le(out, 0);
        u32le(out, 0);
        u32le(out, if self.zip64 { MAX32 } else { narrow(offset) });
        out.extend_from_slice(&item.name);
        out.extend_from_slice(&extra);
        out.extend_from_slice(&item.comment);
    }
}

/// An ASiC-S holding `content` as `name`, with `mimetype` first and stored.
pub fn asic_s(name: &str, content: &[u8], signature: Option<(&str, &[u8])>) -> Zip {
    let mut items = vec![
        Item::stored("mimetype", b"application/vnd.etsi.asic-s+zip"),
        Item::deflated(name, content),
    ];
    if let Some((name, bytes)) = signature {
        items.push(Item::deflated(name, bytes));
    }
    Zip::new(items)
}

/// An entry of an archive as its bytes lie: the name of its central record, its local header
/// with what follows up to the next record, and its entry comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Vec<u8>,
    pub local: Vec<u8>,
    pub comment: Vec<u8>,
}

/// The entries of an archive without ZIP64, in central directory order.
pub fn records(bytes: &[u8]) -> Vec<Record> {
    let le16 = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
    let le32 = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let end = bytes.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
    let central = le32(end + 16);
    let mut found = Vec::new();
    let mut at = central;
    while bytes.get(at..at + 4) == Some(b"PK\x01\x02") {
        let (name, extra, comment) = (le16(at + 28), le16(at + 30), le16(at + 32));
        let name_at = at + 46;
        found.push((
            le32(at + 42),
            bytes[name_at..name_at + name].to_vec(),
            bytes[name_at + name + extra..name_at + name + extra + comment].to_vec(),
        ));
        at = name_at + name + extra + comment;
    }
    let mut starts: Vec<usize> = found.iter().map(|(offset, ..)| *offset).collect();
    starts.push(central);
    starts.sort_unstable();
    found
        .into_iter()
        .map(|(offset, name, comment)| {
            let next = starts.iter().find(|&&s| s > offset).copied().unwrap();
            Record {
                name,
                local: bytes[offset..next].to_vec(),
                comment,
            }
        })
        .collect()
}
