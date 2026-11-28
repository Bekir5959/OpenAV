//! ACL-protected named-pipe IPC between the service and its clients, client verification and the message schema.
//!
//! Pure logic is platform-independent; Windows adapters live behind `cfg(windows)`.
