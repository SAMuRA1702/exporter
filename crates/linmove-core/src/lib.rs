//! Core domain models, transport, profiling, diffing, and rollback engine for LinMove.

pub mod apps_adapter;
pub mod crypto;
pub mod de_adapter;
pub mod diff;
pub mod discovery;
pub mod framing;
pub mod hardware;
pub mod keyring;
pub mod model;
pub mod offline;
pub mod os_adapter;
pub mod privileged;
pub mod rollback;
pub mod safety;
pub mod transfer;
pub mod user_apply;
