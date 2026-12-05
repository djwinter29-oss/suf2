// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

use suf2_receiver::manifest::VerifiedManifest;
use suf2_receiver::port::crypto::CryptoPort;
use suf2_receiver::port::key::KeyPort;
use suf2_receiver::session::{
    BlockKind, BlockLocation, BlockMetadata, BlockPolicy, PackageCryptoSession, SessionError,
};
use suf2_receiver::types::BLOCK_PLAINTEXT_MAX;
use suf2_receiver::{Status, BLOCK_SIZE, MAX_MANIFEST_SIZE};

use super::verify::{verify_manifest, verify_regions};
use super::{Policy, Staging, Target};

const FIXED_SIZE: usize = 120;
const REGION_ENTRY_SIZE: usize = 40;
const REGION_COUNT_OFFSET: usize = 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    Idle,
    Collecting,
    Complete,
    Failed,
}

/// What `write_sector` did with a 512-byte host write.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SectorResult {
    /// Not SUF2 traffic for this family, or the package is already complete.
    Ignored,
    Staged,
    Duplicate,
    /// Rejected; the session is now failed with this cause.
    Rejected(Status),
}

#[derive(Clone, Copy)]
struct Block {
    target: u32,
    useful: u16,
    kind: Option<BlockKind>,
    encrypted: bool,
}

const EMPTY: Block = Block {
    target: 0,
    useful: 0,
    kind: None,
    encrypted: false,
};

/// Receives one package at a time, like the C `boot_session_t`.
///
/// `N` is the most blocks retained; it sizes the per-block table.
pub struct Collector<const N: usize> {
    policy: Policy,
    target: Target,
    block_policy: BlockPolicy,
    crypto: PackageCryptoSession,
    phase: Phase,
    error: Option<Status>,
    began: bool,
    verified: bool,
    num_blocks: u32,
    received: u32,
    image_blocks: u32,
    manifest_blocks: u32,
    image_bytes: u32,
    manifest: [u8; MAX_MANIFEST_SIZE],
    cover: [bool; MAX_MANIFEST_SIZE],
    manifest_covered: usize,
    manifest_extent: usize,
    manifest_length: usize,
    blocks: [Block; N],
}

fn session_status(error: SessionError, has_key: bool) -> Status {
    match error {
        SessionError::InvalidArgument => Status::Argument,
        SessionError::InvalidFormat => Status::BlockFormat,
        SessionError::OutOfBounds => Status::BlockBounds,
        SessionError::InvalidPadding => Status::Padding,
        SessionError::PackageMismatch => Status::PackageMismatch,
        SessionError::EncryptionRequired => Status::PolicyEncryptionRequired,
        SessionError::KeyUnavailable if !has_key => Status::NoDecryptionKey,
        SessionError::KeyUnavailable => Status::UnknownKey,
        SessionError::InvalidTag => Status::GcmTag,
        SessionError::Failed => Status::SessionFailed,
        SessionError::BackendFailed => Status::CryptoBackend,
    }
}

impl<const N: usize> Collector<N> {
    pub const fn new(policy: Policy, target: Target) -> Self {
        Self {
            policy,
            target,
            block_policy: BlockPolicy {
                family_id: policy.family_id,
                max_blocks: N as u32,
                max_manifest_size: (FIXED_SIZE + REGION_ENTRY_SIZE * policy.max_regions as usize)
                    as u32,
                image_capacity: BLOCK_PLAINTEXT_MAX as u32,
                manifest_capacity: BLOCK_PLAINTEXT_MAX as u32,
                require_encryption: policy.require_encryption,
            },
            crypto: PackageCryptoSession::new(),
            phase: Phase::Idle,
            error: None,
            began: false,
            verified: false,
            num_blocks: 0,
            received: 0,
            image_blocks: 0,
            manifest_blocks: 0,
            image_bytes: 0,
            manifest: [0; MAX_MANIFEST_SIZE],
            cover: [false; MAX_MANIFEST_SIZE],
            manifest_covered: 0,
            manifest_extent: 0,
            manifest_length: 0,
            blocks: [EMPTY; N],
        }
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn error(&self) -> Option<Status> {
        self.error
    }
    pub fn received(&self) -> u32 {
        self.received
    }
    pub fn num_blocks(&self) -> u32 {
        self.num_blocks
    }
    pub fn manifest(&self) -> &[u8] {
        &self.manifest[..self.manifest_length]
    }

    /// Forget the package and its failure, ready for a fresh transfer.
    pub fn reset(&mut self) {
        self.crypto.clear();
        self.blocks.fill(EMPTY);
        self.phase = Phase::Idle;
        self.error = None;
        self.began = false;
        self.verified = false;
        self.num_blocks = 0;
        self.received = 0;
        self.image_blocks = 0;
        self.manifest_blocks = 0;
        self.image_bytes = 0;
        self.manifest.fill(0);
        self.cover.fill(false);
        self.manifest_covered = 0;
        self.manifest_extent = 0;
        self.manifest_length = 0;
    }

    pub fn abort(&mut self, cause: Status) {
        self.crypto.clear();
        self.verified = false;
        self.phase = Phase::Failed;
        self.error = Some(cause);
    }

    fn accept_fragment(&mut self, offset: u32, data: &[u8]) -> Result<(), Status> {
        let (start, end) = (offset as usize, offset as usize + data.len());
        if end > MAX_MANIFEST_SIZE || (self.manifest_length != 0 && end > self.manifest_length) {
            return Err(Status::BlockBounds);
        }
        if self.cover[start..end].iter().any(|&c| c) {
            return Err(Status::Coverage);
        }
        self.manifest[start..end].copy_from_slice(data);
        self.cover[start..end].fill(true);
        self.manifest_covered += data.len();
        self.manifest_extent = self.manifest_extent.max(end);
        let count = REGION_COUNT_OFFSET..REGION_COUNT_OFFSET + 4;
        if self.manifest_length == 0 && self.cover[count.clone()].iter().all(|&c| c) {
            let regions = u32::from_le_bytes(self.manifest[count].try_into().unwrap());
            if regions == 0 || regions > self.policy.max_regions {
                return Err(Status::ManifestFormat);
            }
            self.manifest_length = FIXED_SIZE + REGION_ENTRY_SIZE * regions as usize;
        }
        if self.manifest_length != 0 && self.manifest_extent > self.manifest_length {
            return Err(Status::BlockBounds);
        }
        Ok(())
    }

    fn compare_duplicate<S: Staging>(
        &self,
        staging: &S,
        old: &Block,
        new: &Block,
        data: &[u8],
    ) -> Result<(), Status> {
        if old.target != new.target
            || old.useful != new.useful
            || old.kind != new.kind
            || old.encrypted != new.encrypted
        {
            return Err(Status::ConflictingDuplicate);
        }
        let useful = new.useful as usize;
        if new.kind == Some(BlockKind::Manifest) {
            let start = new.target as usize;
            return if self.manifest[start..start + useful] == data[..useful] {
                Ok(())
            } else {
                Err(Status::ConflictingDuplicate)
            };
        }
        let mut previous = [0u8; 128];
        let mut offset = 0;
        while offset < useful {
            let n = (useful - offset).min(previous.len());
            staging
                .read(
                    new.target - self.target.execution_base + offset as u32,
                    &mut previous[..n],
                )
                .map_err(|_| Status::Storage)?;
            if previous[..n] != data[offset..offset + n] {
                return Err(Status::ConflictingDuplicate);
            }
            offset += n;
        }
        Ok(())
    }

    fn is_family_traffic(&self, packet: &[u8; BLOCK_SIZE]) -> bool {
        let rd = |o: usize| u32::from_le_bytes(packet[o..o + 4].try_into().unwrap());
        rd(0) == 0x3246_5553
            && rd(4) == 0x9E5D_5157
            && rd(508) == 0x0AB1_6F30
            && rd(8) & 0x2000 != 0
            && rd(28) == self.policy.family_id
    }

    fn receive<C: CryptoPort, K: KeyPort, S: Staging>(
        &mut self,
        crypto: &C,
        keys: &K,
        staging: &mut S,
        packet: &[u8; BLOCK_SIZE],
        plaintext: &mut [u8; BLOCK_PLAINTEXT_MAX],
    ) -> SectorResult {
        match self.phase {
            Phase::Complete => return SectorResult::Ignored,
            Phase::Failed => {
                return if self.is_family_traffic(packet) {
                    SectorResult::Rejected(Status::SessionFailed)
                } else {
                    SectorResult::Ignored
                };
            }
            _ => {}
        }
        match self
            .crypto
            .process(crypto, keys, &self.block_policy, packet, plaintext)
        {
            Ok(None) => SectorResult::Ignored,
            Err(error) => {
                SectorResult::Rejected(session_status(error, self.policy.has_decryption_key))
            }
            Ok(Some(meta)) => match self.store(staging, &meta, plaintext) {
                Ok(true) => SectorResult::Duplicate,
                Ok(false) => SectorResult::Staged,
                Err(status) => SectorResult::Rejected(status),
            },
        }
    }

    fn store<S: Staging>(
        &mut self,
        staging: &mut S,
        meta: &BlockMetadata,
        plaintext: &[u8; BLOCK_PLAINTEXT_MAX],
    ) -> Result<bool, Status> {
        let (location, kind) = match meta.location {
            BlockLocation::Image(address) => (address, BlockKind::Image),
            BlockLocation::Manifest(offset) => (offset, BlockKind::Manifest),
        };
        let useful = meta.plaintext_length as usize;
        let block = Block {
            target: location,
            useful: useful as u16,
            kind: Some(kind),
            encrypted: meta.encrypted,
        };
        if kind == BlockKind::Image {
            let window_end =
                u64::from(self.target.execution_base) + u64::from(self.target.max_image_size);
            if location < self.target.execution_base
                || u64::from(location) + useful as u64 > window_end
            {
                return Err(Status::PolicyAddress);
            }
        }
        if self.phase == Phase::Idle {
            self.num_blocks = meta.num_blocks;
            self.phase = Phase::Collecting;
        }
        let index = meta.block_no as usize;
        if let Some(old) = self.blocks.get(index).filter(|b| b.kind.is_some()) {
            self.compare_duplicate(staging, old, &block, plaintext)?;
            return Ok(true);
        }
        if kind == BlockKind::Manifest {
            self.accept_fragment(location, &plaintext[..useful])?;
        } else {
            if u64::from(self.image_bytes) + useful as u64 > u64::from(self.target.max_image_size) {
                return Err(Status::PolicySize);
            }
            if !self.began {
                self.began = true;
                staging.begin()?;
            }
            staging
                .write(location - self.target.execution_base, &plaintext[..useful])
                .map_err(|_| Status::Storage)?;
        }
        *self.blocks.get_mut(index).ok_or(Status::BlockBounds)? = block;
        if kind == BlockKind::Image {
            self.image_blocks += 1;
            self.image_bytes += useful as u32;
        } else {
            self.manifest_blocks += 1;
        }
        self.received += 1;
        if self.received == self.num_blocks {
            self.phase = Phase::Complete;
            self.crypto.clear();
        }
        Ok(false)
    }

    /// Process one complete 512-byte sector written by the host.
    pub fn write_sector<C: CryptoPort, K: KeyPort, S: Staging>(
        &mut self,
        crypto: &C,
        keys: &K,
        staging: &mut S,
        packet: &[u8; BLOCK_SIZE],
    ) -> SectorResult {
        let mut plaintext = [0u8; BLOCK_PLAINTEXT_MAX];
        let result = self.receive(crypto, keys, staging, packet, &mut plaintext);
        plaintext.fill(0);
        if let SectorResult::Rejected(cause) = result {
            if self.phase != Phase::Failed {
                self.abort(cause);
            }
        }
        result
    }

    fn check_image_map(&self, info: &VerifiedManifest<'_>) -> Result<(), Status> {
        let region_end = |i: usize| {
            info.region(i)
                .map(|r| u64::from(r.start()) + u64::from(r.length()))
        };
        let mut region = 0usize;
        let mut cursor = u64::from(info.region(0).ok_or(Status::Coverage)?.start());
        let images = self.blocks[..self.num_blocks as usize]
            .iter()
            .filter(|b| b.kind == Some(BlockKind::Image));
        for block in images {
            let mut end = region_end(region).ok_or(Status::Coverage)?;
            if cursor == end {
                region += 1;
                cursor = u64::from(info.region(region).ok_or(Status::Coverage)?.start());
                end = region_end(region).ok_or(Status::Coverage)?;
            }
            if u64::from(block.target) != cursor || cursor + u64::from(block.useful) > end {
                return Err(Status::Coverage);
            }
            cursor += u64::from(block.useful);
        }
        if region + 1 == info.region_count() && Some(cursor) == region_end(region) {
            Ok(())
        } else {
            Err(Status::Coverage)
        }
    }

    /// Verify the completed package. On failure the session is aborted.
    pub fn verify_candidate<C: CryptoPort, K: KeyPort, S: Staging>(
        &mut self,
        crypto: &C,
        keys: &K,
        staging: &S,
    ) -> Result<(), Status> {
        if self.phase != Phase::Complete {
            return Err(Status::Argument);
        }
        let result = self.verify_inner(crypto, keys, staging);
        match result {
            Ok(()) => self.verified = true,
            Err(cause) => self.abort(cause),
        }
        result
    }

    fn verify_inner<C: CryptoPort, K: KeyPort, S: Staging>(
        &self,
        crypto: &C,
        keys: &K,
        staging: &S,
    ) -> Result<(), Status> {
        if self.manifest_blocks == 0 || self.image_blocks == 0 {
            return Err(Status::BlockCount);
        }
        if self.manifest_length == 0 || self.manifest_covered != self.manifest_length {
            return Err(Status::Coverage);
        }
        let info = verify_manifest(
            crypto,
            keys,
            &self.manifest[..self.manifest_length],
            &self.policy,
            &self.target,
        )?;
        let included: u64 = info.regions().map(|r| u64::from(r.length())).sum();
        let max = BLOCK_PLAINTEXT_MAX as u64;
        if (self.manifest_length as u64) < u64::from(self.manifest_blocks)
            || self.manifest_length as u64 > max * u64::from(self.manifest_blocks)
            || info.region_count() as u64 > u64::from(self.image_blocks)
            || u64::from(self.image_blocks) > included
            || included > max * u64::from(self.image_blocks)
            || u64::from(self.image_bytes) != included
        {
            return Err(Status::BlockCount);
        }
        self.check_image_map(&info)?;
        verify_regions(crypto, &info, &self.target, staging)
    }
}
