// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Synthesized FAT16 sectors for the update drive, mirroring `suf2_disk.h`.
//!
//! Host writes and receiver dispatch belong to the integration; see
//! [`DiskWritePort`](crate::disk_port::DiskWritePort).

use crate::types::{Status, BLOCK_SIZE, DISK_SECTOR_COUNT, DISK_TEXT_SIZE};

const SECTOR_SIZE: u32 = 512;
const SECTORS_PER_CLUSTER: u32 = 8;
const CLUSTERS: u32 = 8000;
const RESERVED_SECTORS: u32 = 1;
const FAT_COUNT: u32 = 2;
const FAT_SECTORS: u32 = 32;
const ROOT_ENTRIES: u32 = 64;
const ROOT_SECTORS: u32 = ROOT_ENTRIES * 32 / SECTOR_SIZE;
const FAT_LBA: u32 = RESERVED_SECTORS;
const ROOT_LBA: u32 = FAT_LBA + FAT_COUNT * FAT_SECTORS;
const DATA_LBA: u32 = ROOT_LBA + ROOT_SECTORS;
const TOTAL_SECTORS: u32 = DATA_LBA + CLUSTERS * SECTORS_PER_CLUSTER;

const _: () = assert!((CLUSTERS + 2) * 2 <= FAT_SECTORS * SECTOR_SIZE);
const _: () = assert!(TOTAL_SECTORS < 0x1_0000);
const _: () = assert!(TOTAL_SECTORS == DISK_SECTOR_COUNT);
const _: () = assert!(SECTOR_SIZE as usize == BLOCK_SIZE);

/// Fixed DOS date (2025-01-01) for generated entries, unrelated to package time.
const FAT_DATE: u16 = ((2025 - 1980) << 9) | (1 << 5) | 1;

/// Short FAT names; `INFO_SUF2.TXT` also has a long-name entry.
const FILES: [&[u8; 11]; 3] = [b"INFO_S~1TXT", b"STATUS  TXT", b"INDEX   HTM"];

/// Project redirect with a browser-link fallback.
const INDEX_HTML: &str = "<!doctype html>\r\n\
<html><head><meta charset=\"utf-8\"><title>SUF2</title>\r\n\
<meta http-equiv=\"refresh\" content=\"0;url=https://github.com/djwinter29-oss/suf2\">\r\n\
</head><body><a href=\"https://github.com/djwinter29-oss/suf2\">\
SUF2 project on GitHub</a></body></html>\r\n";

const _: () = assert!(INDEX_HTML.len() <= (SECTORS_PER_CLUSTER * SECTOR_SIZE) as usize);

/// Text content of the two generated files.
///
/// Each renderer writes UTF-8 or ASCII text into `buf` and returns its length.
/// A length of [`DISK_TEXT_SIZE`] or more is rejected with
/// [`Status::Argument`].
pub trait DiskRenderer {
    /// Fixed `INFO_SUF2.TXT` content. When set, [`info_text`](Self::info_text)
    /// is never called. Must fit in one 4 KiB cluster.
    const INFO_TEXT: Option<&'static str> = None;

    /// Render `INFO_SUF2.TXT`; unused when [`INFO_TEXT`](Self::INFO_TEXT) is set.
    fn info_text(&mut self, _buf: &mut [u8]) -> usize {
        0
    }

    /// Render `STATUS.TXT`.
    fn status_text(&mut self, buf: &mut [u8]) -> usize;
}

/// Read-only virtual FAT16 volume with scratch space for text rendering.
pub struct Disk<R: DiskRenderer> {
    renderer: R,
    text: [u8; DISK_TEXT_SIZE],
}

fn put16(p: &mut [u8], v: u16) {
    p[..2].copy_from_slice(&v.to_le_bytes());
}

fn boot_sector(s: &mut [u8; BLOCK_SIZE]) {
    s[..11].copy_from_slice(&[0xEB, 0x3C, 0x90, b'M', b'S', b'W', b'I', b'N', b'4', b'.', b'1']);
    put16(&mut s[11..], SECTOR_SIZE as u16);
    s[13] = SECTORS_PER_CLUSTER as u8;
    put16(&mut s[14..], RESERVED_SECTORS as u16);
    s[16] = FAT_COUNT as u8;
    put16(&mut s[17..], ROOT_ENTRIES as u16);
    put16(&mut s[19..], TOTAL_SECTORS as u16);
    s[21] = 0xF8;
    put16(&mut s[22..], FAT_SECTORS as u16);
    put16(&mut s[24..], 1); // sectors per track
    put16(&mut s[26..], 1); // heads
    s[36] = 0x80; // drive number
    s[38] = 0x29; // extended boot signature
    s[39..43].copy_from_slice(b"\x32\x46\x55\x53"); // volume serial
    s[43..54].copy_from_slice(b"SUF2BOOT   ");
    s[54..62].copy_from_slice(b"FAT16   ");
    s[510] = 0x55;
    s[511] = 0xAA;
}

fn fat_sector(index: u32, s: &mut [u8; BLOCK_SIZE]) {
    if index != 0 {
        return;
    }
    put16(&mut s[0..], 0xFFF8); // media descriptor
    put16(&mut s[2..], 0xFFFF);
    for i in 0..FILES.len() {
        put16(&mut s[4 + 2 * i..], 0xFFFF); // one cluster each
    }
}

fn info_name_entry(e: &mut [u8]) {
    const NAME: &[u8; 13] = b"INFO_SUF2.TXT";
    const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    let checksum = FILES[0]
        .iter()
        .fold(0u8, |sum, &b| sum.rotate_right(1).wrapping_add(b));
    e[0] = 0x41;
    e[11] = 0x0f;
    e[13] = checksum;
    for (&c, &at) in NAME.iter().zip(&OFFSETS) {
        put16(&mut e[at..], u16::from(c));
    }
}

impl<R: DiskRenderer> Disk<R> {
    /// Create a disk that renders text through `renderer`.
    pub const fn new(renderer: R) -> Self {
        Self { renderer, text: [0; DISK_TEXT_SIZE] }
    }

    /// Borrow the renderer, for example to update its state.
    pub fn renderer_mut(&mut self) -> &mut R {
        &mut self.renderer
    }

    /// Render file `file` if needed; returns whether its bytes are in the
    /// scratch buffer (else `static_content`) and their length.
    fn file_content(&mut self, file: usize) -> Result<(bool, usize), Status> {
        if file == 0 {
            if let Some(text) = R::INFO_TEXT {
                debug_assert!(text.len() <= (SECTORS_PER_CLUSTER * SECTOR_SIZE) as usize);
                return Ok((false, text.len()));
            }
        }
        if file == 2 {
            return Ok((false, INDEX_HTML.len()));
        }
        let len = if file == 0 {
            self.renderer.info_text(&mut self.text)
        } else {
            self.renderer.status_text(&mut self.text)
        };
        if len < DISK_TEXT_SIZE {
            Ok((true, len))
        } else {
            Err(Status::Argument)
        }
    }

    fn static_content(file: usize) -> &'static [u8] {
        match (file, R::INFO_TEXT) {
            (0, Some(text)) => text.as_bytes(),
            _ => INDEX_HTML.as_bytes(),
        }
    }

    fn root_sector(&mut self, index: u32, s: &mut [u8; BLOCK_SIZE]) -> Result<(), Status> {
        if index != 0 {
            return Ok(());
        }
        s[..11].copy_from_slice(b"SUF2BOOT   ");
        s[11] = 0x08; // volume label
        put16(&mut s[24..], FAT_DATE);
        info_name_entry(&mut s[32..64]);
        for i in 0..FILES.len() {
            let (_, len) = self.file_content(i)?;
            let e = &mut s[32 * (2 + i)..32 * (3 + i)];
            e[..11].copy_from_slice(FILES[i]);
            e[11] = 0x01;
            put16(&mut e[16..], FAT_DATE);
            put16(&mut e[18..], FAT_DATE);
            put16(&mut e[24..], FAT_DATE);
            put16(&mut e[26..], 2 + i as u16);
            e[28..32].copy_from_slice(&(len as u32).to_le_bytes());
        }
        Ok(())
    }

    fn data_sector(&mut self, index: u32, s: &mut [u8; BLOCK_SIZE]) -> Result<(), Status> {
        let cluster = (index / SECTORS_PER_CLUSTER) as usize;
        let within = ((index % SECTORS_PER_CLUSTER) * SECTOR_SIZE) as usize;
        if cluster >= FILES.len() {
            return Ok(());
        }
        let (in_scratch, len) = self.file_content(cluster)?;
        let content: &[u8] = if in_scratch { &self.text } else { Self::static_content(cluster) };
        if within < len {
            let n = (len - within).min(BLOCK_SIZE);
            s[..n].copy_from_slice(&content[within..within + n]);
        }
        Ok(())
    }

    fn render_sector(&mut self, lba: u32, s: &mut [u8; BLOCK_SIZE]) -> Result<(), Status> {
        s.fill(0);
        if lba == 0 {
            boot_sector(s);
        } else if lba < ROOT_LBA {
            fat_sector((lba - FAT_LBA) % FAT_SECTORS, s);
        } else if lba < DATA_LBA {
            return self.root_sector(lba - ROOT_LBA, s);
        } else if lba < TOTAL_SECTORS {
            return self.data_sector(lba - DATA_LBA, s);
        }
        Ok(())
    }

    /// Read a byte range from the synthesized FAT16 volume.
    ///
    /// `offset` is a byte offset from `lba` and may span sectors. The whole
    /// range must remain inside the volume. Serialize access: reads share
    /// scratch buffers. A renderer failure may leave earlier sectors in
    /// `buffer`.
    ///
    /// Returns [`Status::Argument`] for an invalid range or an oversized
    /// renderer result.
    pub fn read(&mut self, lba: u32, offset: u32, buffer: &mut [u8]) -> Result<(), Status> {
        let size = u32::try_from(buffer.len()).map_err(|_| Status::Argument)?;
        if offset > u32::MAX - size
            || lba >= TOTAL_SECTORS
            || u64::from(offset) + u64::from(size)
                > u64::from(TOTAL_SECTORS - lba) * u64::from(SECTOR_SIZE)
        {
            return Err(Status::Argument);
        }
        let mut done = 0u32;
        while done < size {
            let pos = offset + done;
            let within = pos % SECTOR_SIZE;
            let n = (SECTOR_SIZE - within).min(size - done);
            let mut sector = [0u8; BLOCK_SIZE];
            self.render_sector(lba + pos / SECTOR_SIZE, &mut sector)?;
            buffer[done as usize..(done + n) as usize]
                .copy_from_slice(&sector[within as usize..(within + n) as usize]);
            done += n;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Text;

    impl DiskRenderer for Text {
        fn info_text(&mut self, buf: &mut [u8]) -> usize {
            buf[..4].copy_from_slice(b"info");
            4
        }

        fn status_text(&mut self, buf: &mut [u8]) -> usize {
            buf[..6].copy_from_slice(b"status");
            6
        }
    }

    struct Fixed;

    impl DiskRenderer for Fixed {
        const INFO_TEXT: Option<&'static str> = Some("fixed");

        fn status_text(&mut self, _buf: &mut [u8]) -> usize {
            DISK_TEXT_SIZE
        }
    }

    fn sector(disk: &mut Disk<impl DiskRenderer>, lba: u32) -> [u8; 512] {
        let mut s = [0; 512];
        disk.read(lba, 0, &mut s).unwrap();
        s
    }

    #[test]
    fn boot_sector_describes_the_volume() {
        let mut d = Disk::new(Text);
        let s = sector(&mut d, 0);
        assert_eq!(&s[43..54], b"SUF2BOOT   ");
        assert_eq!(u16::from_le_bytes([s[19], s[20]]) as u32, DISK_SECTOR_COUNT);
        assert_eq!(&s[510..], &[0x55, 0xAA]);
    }

    #[test]
    fn root_directory_lists_three_files_with_lengths() {
        let mut d = Disk::new(Text);
        let s = sector(&mut d, ROOT_LBA);
        assert_eq!(&s[64..75], b"INFO_S~1TXT");
        assert_eq!(&s[96..107], b"STATUS  TXT");
        assert_eq!(&s[128..139], b"INDEX   HTM");
        assert_eq!(u32::from_le_bytes(s[92..96].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(s[124..128].try_into().unwrap()), 6);
        assert_eq!(
            u32::from_le_bytes(s[156..160].try_into().unwrap()) as usize,
            INDEX_HTML.len()
        );
        assert_eq!(s[45], 119); // checksum of the short name, computed independently
    }

    #[test]
    fn data_clusters_hold_the_rendered_text() {
        let mut d = Disk::new(Text);
        assert_eq!(&sector(&mut d, DATA_LBA)[..4], b"info");
        assert_eq!(&sector(&mut d, DATA_LBA + 8)[..6], b"status");
        assert!(sector(&mut d, DATA_LBA + 16).starts_with(b"<!doctype html>"));
        assert_eq!(sector(&mut d, DATA_LBA + 24), [0; 512]);
    }

    #[test]
    fn multi_sector_reads_match_single_sector_reads() {
        let mut d = Disk::new(Text);
        let mut span = [0; 1024];
        d.read(ROOT_LBA - 1, 500, &mut span).unwrap();
        let mut expect = [0; 1536];
        for i in 0..3 {
            expect[i * 512..(i + 1) * 512].copy_from_slice(&sector(&mut d, ROOT_LBA - 1 + i as u32));
        }
        assert_eq!(span[..], expect[500..1524]);
    }

    #[test]
    fn out_of_range_reads_are_rejected() {
        let mut d = Disk::new(Text);
        let mut one = [0; 1];
        assert_eq!(d.read(DISK_SECTOR_COUNT, 0, &mut one), Err(Status::Argument));
        assert_eq!(d.read(DISK_SECTOR_COUNT - 1, 512, &mut one), Err(Status::Argument));
        assert_eq!(d.read(0, u32::MAX, &mut one), Err(Status::Argument));
        assert_eq!(d.read(DISK_SECTOR_COUNT - 1, 511, &mut one), Ok(()));
        assert_eq!(d.read(DISK_SECTOR_COUNT, 0, &mut []), Err(Status::Argument));
    }

    #[test]
    fn fixed_info_text_replaces_the_callback_and_oversized_text_fails() {
        let mut d = Disk::new(Fixed);
        assert_eq!(&sector(&mut d, DATA_LBA)[..5], b"fixed");
        let mut s = [0; 512];
        assert_eq!(d.read(ROOT_LBA, 0, &mut s), Err(Status::Argument));
    }
}
