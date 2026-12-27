//! Telegram bot front-end for teagarden.
//!
//! Exposes a long-polling bot that maps Telegram slash-commands onto the
//! teagarden REST API, gated by a per-user role/permission model. The
//! submodules cover command handling, configuration, role-based access
//! control, the polling runtime, and the Telegram Bot API client.

#![deny(missing_docs)]

/// Slash-command handlers and the thin REST client they call into.
pub mod commands;
/// Runtime configuration for the bot (tokens, owner id, store path, API URL).
pub mod config;
/// Role-based access control: roles, permissions, and the user-role store.
pub mod rbac;
/// The long-polling runtime that drives the bot.
pub mod runner;
/// Minimal Telegram Bot API types and client used for getUpdates/sendMessage.
pub mod telegram_api;

pub use commands::{
    handle_mkdir, handle_private, handle_public, handle_search, handle_set_role, handle_stats,
    handle_stop, CommandResult, ParseMode, RestApiClient,
};
pub use config::BotConfig;
pub use rbac::{role_has_permission, BotPermission, BotRole, UserRoleStore};
pub use runner::BotRunner;
pub use telegram_api::{Chat, Message, TelegramApi, TelegramBotClient, Update, User};
