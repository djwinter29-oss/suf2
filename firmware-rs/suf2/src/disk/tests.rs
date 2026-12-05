// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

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
    assert_eq!(
        d.read(DISK_SECTOR_COUNT, 0, &mut one),
        Err(Status::Argument)
    );
    assert_eq!(
        d.read(DISK_SECTOR_COUNT - 1, 512, &mut one),
        Err(Status::Argument)
    );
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
