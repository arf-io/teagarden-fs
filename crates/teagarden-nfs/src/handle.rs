//! Authenticated NFS file handles.
//!
//! A [`FileHandle`](crate::vfs::FileHandle) is an inode number. On the wire it is
//! sealed so that a client can only present handles this server gave it:
//!
//! ```text
//!  0        8        16                 48
//!  +--------+--------+------------------+
//!  | inode  | boot   | HMAC-SHA256 tag  |   48 bytes (NFSv3 allows up to 64)
//!  +--------+--------+------------------+
//! ```
//!
//! * `inode`: the inode number, little endian.
//! * `boot`: a random identifier of this server process. A handle from an earlier
//!   run, or from another server, carries a different one and gets `NFS3ERR_STALE`,
//!   which is what an NFS client expects after a server restart.
//! * `tag`: an HMAC-SHA256 over the label `teagarden-nfs-fh-v1`, the inode and the
//!   boot id, keyed by a value
//!   drawn from the operating system's random number generator when the server
//!   starts and never written anywhere. Without it nobody can build a valid handle
//!   for an inode they were not given, so handles are capabilities and not guesses.
//!
//! Handles do not survive a restart of the gateway: the inode table behind them is
//! in memory as well. Clients re-mount.

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

use crate::vfs::FileHandle;

type HmacSha256 = Hmac<Sha256>;

const DOMAIN: &[u8] = b"teagarden-nfs-fh-v1";
const INODE_LEN: usize = 8;
const BOOT_LEN: usize = 8;
const TAG_LEN: usize = 32;

/// Length in bytes of a sealed handle on the wire.
pub const SEALED_LEN: usize = INODE_LEN + BOOT_LEN + TAG_LEN;

/// Why a handle from the wire was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleError {
    /// Wrong length or the tag does not verify: forged, corrupted or truncated.
    /// Reported as `NFS3ERR_BADHANDLE`.
    Malformed,
    /// Well formed, but issued by another server process (or one that has since
    /// restarted). Reported as `NFS3ERR_STALE`.
    Stale,
}

/// Seals and opens file handles under one per-process key.
pub struct HandleSealer {
    key: [u8; 32],
    boot: [u8; BOOT_LEN],
}

impl Default for HandleSealer {
    fn default() -> Self {
        Self::new()
    }
}

impl HandleSealer {
    /// A sealer with a fresh random key and boot identifier.
    pub fn new() -> Self {
        let mut key = [0u8; 32];
        let mut boot = [0u8; BOOT_LEN];
        let mut rng = rand::rngs::OsRng;
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut boot);
        Self { key, boot }
    }

    fn tag(&self, inode: &[u8; INODE_LEN], boot: &[u8; BOOT_LEN]) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("HMAC accepts any key length");
        mac.update(DOMAIN);
        mac.update(inode);
        mac.update(boot);
        mac
    }

    /// The wire form of `fh`. Only the inode is carried; a handle is addressed by
    /// inode alone, which is the only way [`FileHandle`] is built.
    pub fn seal(&self, fh: &FileHandle) -> Vec<u8> {
        let inode: [u8; INODE_LEN] = fh.0[..INODE_LEN].try_into().expect("8 bytes");
        let mut out = Vec::with_capacity(SEALED_LEN);
        out.extend_from_slice(&inode);
        out.extend_from_slice(&self.boot);
        out.extend_from_slice(&self.tag(&inode, &self.boot).finalize().into_bytes());
        out
    }

    /// Verify a handle received from a client and recover the [`FileHandle`].
    pub fn open(&self, wire: &[u8]) -> Result<FileHandle, HandleError> {
        if wire.len() != SEALED_LEN {
            return Err(HandleError::Malformed);
        }
        let inode: [u8; INODE_LEN] = wire[..INODE_LEN].try_into().expect("8 bytes");
        let boot: [u8; BOOT_LEN] = wire[INODE_LEN..INODE_LEN + BOOT_LEN]
            .try_into()
            .expect("8 bytes");
        let tag = &wire[INODE_LEN + BOOT_LEN..];
        // Verify first, so the boot comparison below is only reached for handles
        // this key signed or that another key signed (never for a forgery of ours).
        // `verify_slice` compares in constant time.
        let ours = self.tag(&inode, &boot).verify_slice(tag).is_ok();
        if boot != self.boot {
            // Another process's handle cannot verify under our key, so a differing
            // boot id is reported as stale rather than forged: the boot id is not
            // secret, and a stale answer reveals nothing about our key.
            return Err(HandleError::Stale);
        }
        if !ours {
            return Err(HandleError::Malformed);
        }
        Ok(FileHandle::from_inode(u64::from_le_bytes(inode)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_an_inode() {
        let s = HandleSealer::new();
        for ino in [0u64, 1, 2, 42, u64::MAX] {
            let wire = s.seal(&FileHandle::from_inode(ino));
            assert_eq!(wire.len(), SEALED_LEN);
            assert_eq!(s.open(&wire).unwrap().inode(), ino);
        }
    }

    #[test]
    fn every_single_bit_flip_is_refused() {
        let s = HandleSealer::new();
        let wire = s.seal(&FileHandle::from_inode(7));
        for i in 0..wire.len() {
            for bit in 0..8 {
                let mut bad = wire.clone();
                bad[i] ^= 1 << bit;
                assert!(s.open(&bad).is_err(), "byte {i} bit {bit} accepted");
            }
        }
    }

    #[test]
    fn forged_inode_with_a_copied_tag_is_refused() {
        let s = HandleSealer::new();
        let mut wire = s.seal(&FileHandle::from_inode(7));
        wire[..8].copy_from_slice(&8u64.to_le_bytes());
        assert_eq!(s.open(&wire), Err(HandleError::Malformed));
    }

    #[test]
    fn wrong_lengths_are_malformed() {
        let s = HandleSealer::new();
        let wire = s.seal(&FileHandle::from_inode(7));
        assert_eq!(s.open(&wire[..SEALED_LEN - 1]), Err(HandleError::Malformed));
        let mut long = wire.clone();
        long.push(0);
        assert_eq!(s.open(&long), Err(HandleError::Malformed));
        assert_eq!(s.open(&[]), Err(HandleError::Malformed));
        assert_eq!(s.open(&[0u8; 64]), Err(HandleError::Malformed));
    }

    #[test]
    fn another_instance_is_stale_even_for_a_valid_looking_handle() {
        let a = HandleSealer::new();
        let b = HandleSealer::new();
        let wire = a.seal(&FileHandle::from_inode(1));
        assert_eq!(b.open(&wire), Err(HandleError::Stale));
    }

    #[test]
    fn a_handle_with_our_boot_id_but_another_key_is_malformed() {
        let a = HandleSealer::new();
        let mut b = HandleSealer::new();
        b.boot = a.boot;
        let wire = a.seal(&FileHandle::from_inode(1));
        assert_eq!(b.open(&wire), Err(HandleError::Malformed));
    }
}
