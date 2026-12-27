use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::server::{BlockDevice, BLOCK_SIZE};

/// File-backed block device.
///
/// Reads and writes a raw disk-image file using seekable synchronous I/O.
/// Thread-safe via a `Mutex` on the file handle.
///
/// In production, `path` should point to a file inside a teagarden FUSE mount
/// so that all block data is transparently encrypted before reaching Telegram.
pub struct FileBlockDevice {
    inner: Mutex<File>,
    capacity_bytes: u64,
    path: PathBuf,
}

impl FileBlockDevice {
    /// Create a new disk image of `size_bytes`.
    ///
    /// `size_bytes` must be a non-zero multiple of `BLOCK_SIZE`.
    /// The file is created (or truncated) and sparse-extended to `size_bytes`
    /// via `set_len`; actual zero-fill is deferred to the OS/filesystem.
    pub fn create(path: impl AsRef<Path>, size_bytes: u64) -> std::io::Result<Self> {
        assert!(
            size_bytes > 0 && size_bytes.is_multiple_of(BLOCK_SIZE as u64),
            "size must be a non-zero multiple of BLOCK_SIZE"
        );
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path.as_ref())?;
        file.set_len(size_bytes)?;
        Ok(Self {
            inner: Mutex::new(file),
            capacity_bytes: size_bytes,
            path: path.as_ref().to_path_buf(),
        })
    }

    /// Open an existing disk image.
    ///
    /// The file's on-disk size determines the device capacity.
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.as_ref())?;
        let capacity_bytes = file.metadata()?.len();
        assert!(
            capacity_bytes % BLOCK_SIZE as u64 == 0,
            "image size must be a multiple of BLOCK_SIZE"
        );
        Ok(Self {
            inner: Mutex::new(file),
            capacity_bytes,
            path: path.as_ref().to_path_buf(),
        })
    }

    /// Path of the backing image file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl BlockDevice for FileBlockDevice {
    fn capacity(&self) -> u64 {
        self.capacity_bytes
    }

    fn read_blocks(&self, lba: u64, count: u32, buf: &mut [u8]) -> std::io::Result<()> {
        let (offset, len) = self.checked_range(lba, count, "read")?;
        assert_eq!(buf.len(), len as usize);
        let mut f = self.inner.lock().unwrap();
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(buf)
    }

    fn write_blocks(&self, lba: u64, count: u32, data: &[u8]) -> std::io::Result<()> {
        let (offset, len) = self.checked_range(lba, count, "write")?;
        assert_eq!(data.len(), len as usize);
        let mut f = self.inner.lock().unwrap();
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(&data[..len as usize])
    }

    fn flush(&self) -> std::io::Result<()> {
        // Persist buffered writes to durable storage in response to SCSI
        // SYNCHRONIZE CACHE. When the image lives inside a teagarden FUSE mount,
        // this drives the encrypt-and-upload path before reporting success.
        self.inner.lock().unwrap().sync_all()
    }
}

impl FileBlockDevice {
    /// Compute and bounds-check the byte range for an I/O at `lba`/`count`.
    ///
    /// Uses checked arithmetic so a crafted LBA/count cannot wrap `u64` and slip
    /// past the capacity check into an out-of-bounds seek.
    fn checked_range(&self, lba: u64, count: u32, op: &str) -> std::io::Result<(u64, u64)> {
        let oob = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{op} beyond device end"),
            )
        };
        let offset = lba.checked_mul(BLOCK_SIZE as u64).ok_or_else(oob)?;
        let len = (count as u64)
            .checked_mul(BLOCK_SIZE as u64)
            .ok_or_else(oob)?;
        let end = offset.checked_add(len).ok_or_else(oob)?;
        if end > self.capacity_bytes {
            return Err(oob());
        }
        Ok((offset, len))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use super::*;

    const BS: usize = BLOCK_SIZE as usize;

    fn make_device(blocks: u64) -> (tempfile::NamedTempFile, FileBlockDevice) {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let dev = FileBlockDevice::create(tmp.path(), blocks * BLOCK_SIZE as u64).unwrap();
        (tmp, dev)
    }

    // 1. create_and_open_roundtrip
    #[test]
    fn create_and_open_roundtrip() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let size = 8 * BLOCK_SIZE as u64;

        let dev = FileBlockDevice::create(&path, size).unwrap();
        assert_eq!(dev.capacity(), size);
        drop(dev);

        let dev2 = FileBlockDevice::open(&path).unwrap();
        assert_eq!(dev2.capacity(), size);
    }

    // 2. write_single_block_read_back
    #[test]
    fn write_single_block_read_back() {
        let (_tmp, dev) = make_device(4);
        let written: Vec<u8> = (0..BS).map(|i| (i % 251) as u8).collect();
        dev.write_blocks(0, 1, &written).unwrap();

        let mut buf = vec![0u8; BS];
        dev.read_blocks(0, 1, &mut buf).unwrap();
        assert_eq!(buf, written);
    }

    // 3. write_multiple_blocks
    #[test]
    fn write_multiple_blocks() {
        let (_tmp, dev) = make_device(8);
        let written: Vec<u8> = (0..4 * BS).map(|i| (i % 199) as u8).collect();
        dev.write_blocks(0, 4, &written).unwrap();

        let mut buf = vec![0u8; 4 * BS];
        dev.read_blocks(0, 4, &mut buf).unwrap();
        assert_eq!(buf, written);
    }

    // 4. write_at_nonzero_lba
    #[test]
    fn write_at_nonzero_lba() {
        let (_tmp, dev) = make_device(8);
        let written: Vec<u8> = vec![0xABu8; BS];
        dev.write_blocks(3, 1, &written).unwrap();

        // read the written LBA back
        let mut buf = vec![0u8; BS];
        dev.read_blocks(3, 1, &mut buf).unwrap();
        assert_eq!(buf, written);

        // lba 0 must still be zeroes (set_len guarantees sparse zero fill)
        let mut zero_buf = vec![0u8; BS];
        dev.read_blocks(0, 1, &mut zero_buf).unwrap();
        assert!(zero_buf.iter().all(|&b| b == 0));
    }

    // 5. read_beyond_end_returns_error
    #[test]
    fn read_beyond_end_returns_error() {
        let (_tmp, dev) = make_device(4); // capacity = 4 blocks
        let mut buf = vec![0u8; BS];
        // lba 4 is one past the end
        let err = dev.read_blocks(4, 1, &mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    // 6. write_beyond_end_returns_error
    #[test]
    fn write_beyond_end_returns_error() {
        let (_tmp, dev) = make_device(4);
        let data = vec![0u8; BS];
        let err = dev.write_blocks(4, 1, &data).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    // 7. concurrent_writes_do_not_corrupt
    #[test]
    fn concurrent_writes_do_not_corrupt() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        let num_blocks: u64 = 8;
        let dev = Arc::new(FileBlockDevice::create(&path, num_blocks * BLOCK_SIZE as u64).unwrap());

        // 4 threads, each owning 2 contiguous LBAs, writing a unique fill byte
        let handles: Vec<_> = (0u64..4)
            .map(|t| {
                let dev = Arc::clone(&dev);
                let fill = (t as u8 + 1) * 0x11; // 0x11, 0x22, 0x33, 0x44
                let lba = t * 2;
                thread::spawn(move || {
                    let data = vec![fill; 2 * BS];
                    dev.write_blocks(lba, 2, &data).unwrap();
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }

        // Verify each pair of blocks
        for t in 0u64..4 {
            let fill = (t as u8 + 1) * 0x11;
            let lba = t * 2;
            let mut buf = vec![0u8; 2 * BS];
            dev.read_blocks(lba, 2, &mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == fill), "block pair {t} corrupted");
        }
    }

    // 8b. flush_persists_without_error
    #[test]
    fn flush_persists_without_error() {
        let (_tmp, dev) = make_device(4);
        let data = vec![0x5Au8; BS];
        dev.write_blocks(1, 1, &data).unwrap();
        // SYNCHRONIZE CACHE path: flush must fsync without error.
        dev.flush().unwrap();
        let mut buf = vec![0u8; BS];
        dev.read_blocks(1, 1, &mut buf).unwrap();
        assert_eq!(buf, data);
    }

    // 9. overflow_lba_is_rejected_not_panicked
    #[test]
    fn overflow_lba_is_rejected_not_panicked() {
        let (_tmp, dev) = make_device(4);
        let mut buf = vec![0u8; BS];
        // A crafted LBA that would wrap u64 when multiplied by BLOCK_SIZE must be
        // rejected as InvalidInput, never wrap past the capacity check.
        let err = dev.read_blocks(u64::MAX, 1, &mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let data = vec![0u8; BS];
        let err = dev.write_blocks(u64::MAX / 2, 1, &data).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    // 10. write_zero_fill_on_create
    #[test]
    fn write_zero_fill_on_create() {
        let (_tmp, dev) = make_device(4);
        let mut buf = vec![0xFFu8; BS]; // pre-fill with 0xFF so we notice if read leaves it
        dev.read_blocks(0, 1, &mut buf).unwrap();
        assert!(
            buf.iter().all(|&b| b == 0),
            "newly created device first block should be all zeros"
        );
    }
}
