// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Renders the whole virtual drive and checks it with `fsck.fat` when that
//! reference tool is installed. Library evidence only; USB behavior is not
//! covered.

use std::process::Command;

use suf2_receiver::disk::{Disk, DiskRenderer};
use suf2_receiver::{BLOCK_SIZE, DISK_SECTOR_COUNT};

struct Text;

impl DiskRenderer for Text {
    fn info_text(&mut self, buf: &mut [u8]) -> usize {
        let text = b"conformance info\r\n";
        buf[..text.len()].copy_from_slice(text);
        text.len()
    }

    fn status_text(&mut self, buf: &mut [u8]) -> usize {
        let text = b"status: ready\r\n";
        buf[..text.len()].copy_from_slice(text);
        text.len()
    }
}

#[test]
fn rendered_drive_is_a_consistent_fat16_volume() {
    let probe = Command::new("fsck.fat").arg("--help").output();
    if probe.is_err() {
        eprintln!("skipped: fsck.fat is not installed");
        return;
    }
    let mut disk = Disk::new(Text);
    let mut image = vec![0u8; DISK_SECTOR_COUNT as usize * BLOCK_SIZE];
    for (lba, sector) in image.chunks_exact_mut(BLOCK_SIZE).enumerate() {
        disk.read(lba as u32, 0, sector).unwrap();
    }
    let path = std::env::temp_dir().join(format!("suf2-disk-{}.img", std::process::id()));
    std::fs::write(&path, &image).unwrap();
    let output = Command::new("fsck.fat")
        .arg("-n")
        .arg("-v")
        .arg(&path)
        .output()
        .unwrap();
    std::fs::remove_file(&path).ok();
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "fsck.fat exit {:?}:\n{report}\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(report.contains("16 bit entries"), "{report}");
}
