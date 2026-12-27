//! Volumes from before 1.0.0.
//!
//! Everything a volume sends has to be sealed, and the keys for that are published in
//! a header that the volume's owner signed. A file volume from before 1.0.0 has an
//! unsigned header (TGHD1) and names no owner; a block volume has no header at all.
//! Neither can be sealed, so neither is mounted, and `volume seal` cannot help. Whoever
//! signed such a header first would become the owner, so it is not converted either.

use super::*;

/// Refuse a volume from before 1.0.0 and say how to get its files out. Reads only.
pub(super) async fn refuse(
    transport: &dyn BlockTransport,
    opened: &manager::OpenVolumeResult,
) -> Result<()> {
    // Since 1.0.0 creating and attaching a volume both record the owner's key.
    if opened.config.sdo_owner_public_key.is_some()
        || super::super::wire_seal::install(transport, opened)?
    {
        return Ok(());
    }
    let header = discover_latest_header(
        transport,
        opened.config.telegram_group_id,
        opened.config.telegram_topic_id,
        &opened.hierarchy.integrity,
        None,
    )
    .await?;
    let name = &opened.config.display_name;
    match header {
        None => anyhow::bail!(
            "'{name}' has no header in Telegram: it is a block volume from before 1.0.0. No \
             version since 1.0.0 can mount or seal one. Nothing was changed. To get its files, \
             mount it with the program that made it and copy them into a new volume"
        ),
        Some((_, header, _)) if header.format == 1 => anyhow::bail!(
            "'{name}' is a volume from before 1.0.0. This version can neither mount nor seal it, \
             but it can read it. Nothing was changed. To go on with its files in a new volume:\n  \
             teagarden volume export-objects --out OBJECTS '{name}'\n  \
             teagarden decrypt OBJECTS --out FILES\n  \
             teagarden volume create --name NEW-NAME\n\
             Then mount the new volume and copy FILES into it. FILES holds the current version of \
             each file. The old volume stays as it is"
        ),
        Some(_) => Ok(()),
    }
}
