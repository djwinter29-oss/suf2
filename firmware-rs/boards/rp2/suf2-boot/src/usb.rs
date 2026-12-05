// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! USB mass-storage glue: serves the virtual FAT16 volume and forwards host
//! writes to the loader, like the C demo's `usb/msc.c`.

use suf2_receiver::disk::Disk;
use suf2_receiver::port::disk::DiskWritePort;
use suf2_receiver::{BLOCK_SIZE, DISK_SECTOR_COUNT};
use usb_device::bus::UsbBusAllocator;
use usbd_storage::subclass::scsi::{Scsi, ScsiCommand};
use usbd_storage::subclass::Command;
use usbd_storage::transport::bbb::{BulkOnly, BulkOnlyError};
use usbd_storage::transport::TransportError;

use crate::loader::{Loader, Renderer};

pub type Class = Scsi<BulkOnly<'static, crate::UsbBusType, &'static mut [u8]>>;
type Cmd<'a> = Command<'a, ScsiCommand, Class>;
type Outcome = Result<(), TransportError<BulkOnlyError>>;

const SENSE_ILLEGAL_REQUEST: u8 = 5;
const ASC_INVALID_COMMAND: u8 = 0x20;
const ASC_INVALID_FIELD: u8 = 0x24;
const OP_START_STOP_UNIT: u8 = 0x1b;
const OP_PREVENT_ALLOW_MEDIUM_REMOVAL: u8 = 0x1e;

pub fn new_class(
    bus: &'static UsbBusAllocator<crate::UsbBusType>,
    buffer: &'static mut [u8],
) -> Class {
    Scsi::new(bus, 64, 0, buffer).expect("SCSI buffer holds one sector")
}

/// Progress of the transfer command in flight and the sense data of the last failure.
#[derive(Default)]
pub struct Transfer {
    offset: u32,
    sense: (u8, u8, u8),
}

impl Transfer {
    fn reject(&mut self, command: Cmd<'_>, sense_key: u8, asc: u8) {
        self.offset = 0;
        self.sense = (sense_key, asc, 0);
        command.fail(0);
    }
}

/// Handle one SCSI command; called repeatedly while a data transfer is in progress.
pub fn handle(
    mut command: Cmd<'_>,
    disk: &mut Disk<Renderer>,
    loader: &mut Loader,
    transfer: &mut Transfer,
) -> Outcome {
    match command.kind {
        ScsiCommand::TestUnitReady => command.pass(0),
        ScsiCommand::Inquiry { evpd: false, .. } => {
            let mut data = [0u8; 36];
            data[1] = 0x80; // removable
            data[2] = 0x04;
            data[3] = 0x02;
            data[4] = 31;
            data[8..16].copy_from_slice(b"SUF2    ");
            data[16..32].copy_from_slice(b"SUF2 Loader     ");
            data[32..36].copy_from_slice(b"1.0 ");
            command.try_write_data_all(&data)?;
            command.pass(data.len() as u32);
        }
        ScsiCommand::Inquiry { .. } => {
            transfer.reject(command, SENSE_ILLEGAL_REQUEST, ASC_INVALID_FIELD)
        }
        ScsiCommand::RequestSense { .. } => {
            let (key, asc, ascq) = core::mem::take(&mut transfer.sense);
            let mut data = [0u8; 18];
            data[0] = 0x70;
            data[2] = key;
            data[7] = 10;
            data[12] = asc;
            data[13] = ascq;
            command.try_write_data_all(&data)?;
            command.pass(data.len() as u32);
        }
        ScsiCommand::ModeSense6 { .. } => {
            command.try_write_data_all(&[3, 0, 0, 0])?;
            command.pass(4);
        }
        ScsiCommand::ModeSense10 { .. } => {
            command.try_write_data_all(&[0, 6, 0, 0, 0, 0, 0, 0])?;
            command.pass(8);
        }
        ScsiCommand::ReadCapacity10 => {
            let mut data = [0u8; 8];
            data[..4].copy_from_slice(&(DISK_SECTOR_COUNT - 1).to_be_bytes());
            data[4..].copy_from_slice(&(BLOCK_SIZE as u32).to_be_bytes());
            command.try_write_data_all(&data)?;
            command.pass(8);
        }
        ScsiCommand::ReadFormatCapacities { .. } => {
            let mut data = [0u8; 12];
            data[3] = 8;
            data[4..8].copy_from_slice(&DISK_SECTOR_COUNT.to_be_bytes());
            data[8] = 2; // formatted media
            data[9..12].copy_from_slice(&(BLOCK_SIZE as u32).to_be_bytes()[1..]);
            command.try_write_data_all(&data)?;
            command.pass(12);
        }
        ScsiCommand::Read { lba, len } => {
            let total = u32::from(len) * BLOCK_SIZE as u32;
            if transfer.offset < total {
                let n = (total - transfer.offset).min(BLOCK_SIZE as u32) as usize;
                let mut chunk = [0u8; BLOCK_SIZE];
                if disk
                    .read(lba, transfer.offset, &mut chunk[..n])
                    .is_err()
                {
                    transfer.reject(command, SENSE_ILLEGAL_REQUEST, ASC_INVALID_FIELD);
                    return Ok(());
                }
                transfer.offset += command.write_data(&chunk[..n])? as u32;
            } else {
                transfer.offset = 0;
                command.pass(total);
            }
        }
        ScsiCommand::Write { lba, len } => {
            let total = u32::from(len) * BLOCK_SIZE as u32;
            let mut chunk = [0u8; BLOCK_SIZE];
            let n = command.read_data(&mut chunk)?;
            if loader
                .disk_write(lba, transfer.offset, &chunk[..n])
                .is_err()
            {
                transfer.reject(command, SENSE_ILLEGAL_REQUEST, ASC_INVALID_FIELD);
                return Ok(());
            }
            transfer.offset += n as u32;
            if transfer.offset >= total {
                transfer.offset = 0;
                command.pass(total);
            }
        }
        ScsiCommand::Unknown {
            cmd: OP_PREVENT_ALLOW_MEDIUM_REMOVAL | OP_START_STOP_UNIT,
        } => command.pass(0),
        _ => transfer.reject(command, SENSE_ILLEGAL_REQUEST, ASC_INVALID_COMMAND),
    }
    Ok(())
}
