use anyhow::Result;

/// Refuse to start the incomplete iSCSI target surface.
///
/// The `teagarden-iscsi` library implements login, SCSI framing, CHAP and a TCP
/// server, but SendTargets discovery and LUN enumeration do not yield a device
/// for a real initiator (`docs/ISCSI_SCOPE.md`). Starting a listener that accepts
/// logins and then exposes nothing usable would look like a working target, so
/// this opens no image and binds no socket.
pub async fn serve(image: &str, size_gib: Option<u64>, bind: &str, target_iqn: &str) -> Result<()> {
    let _ = (image, size_gib, bind, target_iqn);
    anyhow::bail!(
        "iSCSI serving is unavailable: SendTargets discovery and LUN enumeration do not interoperate with a real initiator; no target was started"
    )
}
