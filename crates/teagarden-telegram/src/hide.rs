//! Hiding the storage group in the user's own Telegram app.
//!
//! The group is moved into the Archive folder and muted, through the user's
//! own session, so that it does not sit in the chat list for a stray tap to
//! open (and its topics to be deleted from). It prevents an accident; it is not
//! a lock. The owner can still open the group from the Archive and delete
//! topics from any Telegram app.
//!
//! The requests are built here, once, so the real client sends them and the
//! test transport records the very same values.

use grammers_tl_types as tl;

/// Telegram's folder id for the Archive.
pub const ARCHIVE_FOLDER: i32 = 1;
/// Telegram's folder id for the main chat list.
pub const MAIN_FOLDER: i32 = 0;
/// `mute_until` for "forever": the largest value, as Telegram's apps send it.
pub const MUTE_FOREVER: i32 = i32::MAX;

/// `folders.editPeerFolders` moving the group into the Archive (`hidden`) or
/// back to the main list.
pub fn edit_folder_request(
    group_id: i64,
    access_hash: i64,
    hidden: bool,
) -> tl::functions::folders::EditPeerFolders {
    tl::functions::folders::EditPeerFolders {
        folder_peers: vec![tl::enums::InputFolderPeer::Peer(
            tl::types::InputFolderPeer {
                peer: tl::enums::InputPeer::Channel(tl::types::InputPeerChannel {
                    channel_id: group_id,
                    access_hash,
                }),
                folder_id: if hidden { ARCHIVE_FOLDER } else { MAIN_FOLDER },
            },
        )],
    }
}

/// `account.updateNotifySettings` muting the group forever (`hidden`) or
/// unmuting it (`mute_until` 0). Nothing else about the group's notification
/// settings is touched: every other field is left absent.
pub fn notify_settings_request(
    group_id: i64,
    access_hash: i64,
    hidden: bool,
) -> tl::functions::account::UpdateNotifySettings {
    tl::functions::account::UpdateNotifySettings {
        peer: tl::enums::InputNotifyPeer::Peer(tl::types::InputNotifyPeer {
            peer: tl::enums::InputPeer::Channel(tl::types::InputPeerChannel {
                channel_id: group_id,
                access_hash,
            }),
        }),
        settings: tl::enums::InputPeerNotifySettings::Settings(
            tl::types::InputPeerNotifySettings {
                show_previews: None,
                silent: None,
                mute_until: Some(if hidden { MUTE_FOREVER } else { 0 }),
                sound: None,
                stories_muted: None,
                stories_hide_sender: None,
                stories_sound: None,
            },
        ),
    }
}

/// The folder a request moves its group to.
pub fn folder_of(request: &tl::functions::folders::EditPeerFolders) -> Option<i32> {
    match request.folder_peers.as_slice() {
        [tl::enums::InputFolderPeer::Peer(peer)] => Some(peer.folder_id),
        _ => None,
    }
}

/// The `mute_until` a request sets.
pub fn mute_until_of(request: &tl::functions::account::UpdateNotifySettings) -> Option<i32> {
    match &request.settings {
        tl::enums::InputPeerNotifySettings::Settings(settings) => settings.mute_until,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hiding_moves_to_the_archive_folder_and_mutes_to_the_maximum() {
        let folder = edit_folder_request(5, 6, true);
        assert_eq!(folder_of(&folder), Some(1));
        let tl::enums::InputFolderPeer::Peer(peer) = &folder.folder_peers[0];
        assert_eq!(
            peer.peer,
            tl::enums::InputPeer::Channel(tl::types::InputPeerChannel {
                channel_id: 5,
                access_hash: 6
            })
        );
        let mute = notify_settings_request(5, 6, true);
        assert_eq!(mute_until_of(&mute), Some(i32::MAX));
        // Only the mute time is set; previews, sound and the rest are untouched.
        let tl::enums::InputPeerNotifySettings::Settings(settings) = &mute.settings;
        assert!(settings.show_previews.is_none() && settings.silent.is_none());
        assert!(settings.sound.is_none() && settings.stories_muted.is_none());
        assert!(matches!(
            &mute.peer,
            tl::enums::InputNotifyPeer::Peer(p)
                if p.peer == tl::enums::InputPeer::Channel(tl::types::InputPeerChannel {
                    channel_id: 5, access_hash: 6
                })
        ));
    }

    #[test]
    fn showing_returns_to_the_main_list_and_unmutes() {
        assert_eq!(folder_of(&edit_folder_request(5, 6, false)), Some(0));
        assert_eq!(
            mute_until_of(&notify_settings_request(5, 6, false)),
            Some(0)
        );
    }
}
