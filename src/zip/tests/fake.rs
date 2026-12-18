//! Archives made by hand, so each construct and each fault can be laid out.

use miniz_oxide::deflate::compress_to_vec;

use crate::zip::crc::crc32;

#[derive(Clone)]
pub(super) struct Fake {
    name: Vec<u8>,
    local_name: Option<Vec<u8>>,
    flags: u16,
    method: u16,
    content: Vec<u8>,
    data: Option<Vec<u8>>,
    crc: Option<u32>,
    size: Option<u64>,
    descriptor: Option<bool>,
    extra: Vec<u8>,
    comment: Vec<u8>,
    zip64: bool,
    disk: u16,
    offset: Option<u32>,
}

impl Fake {
    pub(super) fn stored_raw(name: &[u8], content: &[u8]) -> Self {
        Self {
            name: name.to_vec(),
            local_name: None,
            flags: 1 << 11,
            method: 0,
            content: content.to_vec(),
            data: None,
            crc: None,
            size: None,
            descriptor: None,
            extra: Vec::new(),
            comment: Vec::new(),
            zip64: false,
            disk: 0,
            offset: None,
        }
    }

    pub(super) fn stored(name: &str, content: &[u8]) -> Self {
        Self::stored_raw(name.as_bytes(), content)
    }

    pub(super) fn deflated(name: &str, content: &[u8]) -> Self {
        Self {
            method: 8,
            ..Self::stored(name, content)
        }
    }

    pub(super) fn flags(mut self, flags: u16) -> Self {
        self.flags = flags;
        self
    }

    pub(super) fn method(mut self, method: u16) -> Self {
        self.method = method;
        self
    }

    pub(super) fn data(mut self, data: &[u8]) -> Self {
        self.data = Some(data.to_vec());
        self
    }

    pub(super) fn crc(mut self, crc: u32) -> Self {
        self.crc = Some(crc);
        self
    }

    pub(super) fn size(mut self, size: u64) -> Self {
        self.size = Some(size);
        self
    }

    pub(super) fn local_name(mut self, name: &str) -> Self {
        self.local_name = Some(name.as_bytes().to_vec());
        self
    }

    pub(super) fn descriptor(mut self) -> Self {
        self.descriptor = Some(true);
        self
    }

    pub(super) fn descriptor_without_signature(mut self) -> Self {
        self.descriptor = Some(false);
        self
    }

    pub(super) fn extra(mut self, extra: &[u8]) -> Self {
        self.extra = extra.to_vec();
        self
    }

    pub(super) fn comment(mut self, comment: &[u8]) -> Self {
        self.comment = comment.to_vec();
        self
    }

    pub(super) fn zip64(mut self) -> Self {
        self.zip64 = true;
        self
    }

    pub(super) fn disk(mut self, disk: u16) -> Self {
        self.disk = disk;
        self
    }

    pub(super) fn offset(mut self, offset: u32) -> Self {
        self.offset = Some(offset);
        self
    }
}

fn u16_le(out: &mut Vec<u8>, value: u16) {
    out.extend(value.to_le_bytes());
}

fn u32_le(out: &mut Vec<u8>, value: u32) {
    out.extend(value.to_le_bytes());
}

fn len16(bytes: &[u8]) -> u16 {
    u16::try_from(bytes.len()).unwrap()
}

fn len32(len: u64) -> u32 {
    u32::try_from(len).unwrap()
}

fn zip64_extra(values: &[u64]) -> Vec<u8> {
    let mut extra = vec![1, 0];
    u16_le(&mut extra, u16::try_from(values.len() * 8).unwrap());
    for value in values {
        extra.extend(value.to_le_bytes());
    }
    extra
}

/// The archive of `entries` in order, with `comment`.
pub(super) fn archive(entries: &[Fake], comment: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for fake in entries {
        let offset = out.len() as u64;
        let data = fake.data.clone().unwrap_or_else(|| match fake.method {
            8 => compress_to_vec(&fake.content, 6),
            _ => fake.content.clone(),
        });
        let crc = fake.crc.unwrap_or_else(|| crc32(&fake.content));
        let size = fake.size.unwrap_or(fake.content.len() as u64);
        let compressed = data.len() as u64;
        let flags = fake.flags | if fake.descriptor.is_some() { 8 } else { 0 };
        let mut local_extra = fake.extra.clone();
        let (local_size, local_compressed) = if fake.zip64 {
            local_extra.extend(zip64_extra(&[size, compressed]));
            (u32::MAX, u32::MAX)
        } else {
            (len32(size), len32(compressed))
        };
        let local_name = fake.local_name.as_ref().unwrap_or(&fake.name);
        u32_le(&mut out, 0x0403_4b50);
        u16_le(&mut out, 20);
        u16_le(&mut out, flags);
        u16_le(&mut out, fake.method);
        u32_le(&mut out, 0);
        if fake.descriptor.is_some() {
            out.extend([0; 12]);
        } else {
            u32_le(&mut out, crc);
            u32_le(&mut out, local_compressed);
            u32_le(&mut out, local_size);
        }
        u16_le(&mut out, len16(local_name));
        u16_le(&mut out, len16(&local_extra));
        out.extend(local_name);
        out.extend(&local_extra);
        out.extend(&data);
        if let Some(signed) = fake.descriptor {
            if signed {
                u32_le(&mut out, 0x0807_4b50);
            }
            u32_le(&mut out, crc);
            if fake.zip64 {
                out.extend(compressed.to_le_bytes());
                out.extend(size.to_le_bytes());
            } else {
                u32_le(&mut out, len32(compressed));
                u32_le(&mut out, len32(size));
            }
        }
        let mut central_extra = fake.extra.clone();
        if fake.zip64 {
            central_extra.extend(zip64_extra(&[size, compressed, offset]));
        }
        u32_le(&mut directory, 0x0201_4b50);
        u16_le(&mut directory, 20);
        u16_le(&mut directory, 20);
        u16_le(&mut directory, flags);
        u16_le(&mut directory, fake.method);
        u32_le(&mut directory, 0);
        u32_le(&mut directory, crc);
        if fake.zip64 {
            directory.extend([0xFF; 8]);
        } else {
            u32_le(&mut directory, len32(compressed));
            u32_le(&mut directory, len32(size));
        }
        u16_le(&mut directory, len16(&fake.name));
        u16_le(&mut directory, len16(&central_extra));
        u16_le(&mut directory, len16(&fake.comment));
        u16_le(&mut directory, fake.disk);
        directory.extend([0; 6]);
        let offset = fake
            .offset
            .unwrap_or(if fake.zip64 { u32::MAX } else { len32(offset) });
        u32_le(&mut directory, offset);
        directory.extend(&fake.name);
        directory.extend(&central_extra);
        directory.extend(&fake.comment);
    }
    let start = len32(out.len() as u64);
    let count = u16::try_from(entries.len()).unwrap();
    let size = len32(directory.len() as u64);
    out.extend(directory);
    out.extend(end_record(count, size, start, comment));
    out
}

pub(super) fn end_record(count: u16, size: u32, start: u32, comment: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    u32_le(&mut out, 0x0605_4b50);
    u32_le(&mut out, 0);
    u16_le(&mut out, count);
    u16_le(&mut out, count);
    u32_le(&mut out, size);
    u32_le(&mut out, start);
    u16_le(&mut out, len16(comment));
    out.extend(comment);
    out
}

/// `archive`, written without a comment, with its end record moved to ZIP64.
pub(super) fn zip64_end(mut archive: Vec<u8>) -> Vec<u8> {
    let end = archive.split_off(archive.len() - 22);
    let count = u64::from(u16::from_le_bytes([end[10], end[11]]));
    let size = u64::from(u32::from_le_bytes(end[12..16].try_into().unwrap()));
    let start = u64::from(u32::from_le_bytes(end[16..20].try_into().unwrap()));
    let record = archive.len() as u64;
    u32_le(&mut archive, 0x0606_4b50);
    archive.extend(44u64.to_le_bytes());
    u16_le(&mut archive, 45);
    u16_le(&mut archive, 45);
    archive.extend([0; 8]);
    for value in [count, count, size, start] {
        archive.extend(value.to_le_bytes());
    }
    u32_le(&mut archive, 0x0706_4b50);
    u32_le(&mut archive, 0);
    archive.extend(record.to_le_bytes());
    u32_le(&mut archive, 1);
    archive.extend(end_record(u16::MAX, u32::MAX, u32::MAX, b""));
    archive
}
