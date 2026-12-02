// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Is a buffer address a user-mode address? (D-203, D-232)
//!
//! The driver copies the client's control message with `MmCopyMemory`, which reads whatever
//! virtual address it is given — a kernel address as well. The Filter Manager is expected to
//! have probed the buffer, but the driver does not rely on that: before the copy it checks
//! itself that the whole range lies in user space, so a kernel address can never be read and
//! decoded as a control message.

/// The lowest address that is not a user-mode address on x64 (`MM_USER_PROBE_ADDRESS`:
/// `0x7FFF_FFFF_0000`, the top of the 47-bit user space minus the 64 KiB no-access area). The
/// driver is built for x64 only. On a machine with 57-bit addresses the real limit is higher:
/// a buffer above this constant is refused there, which costs a control message, never safety.
pub const USER_PROBE_ADDRESS: u64 = 0x0000_7FFF_FFFF_0000;

/// Whether the `len` bytes at `address` lie entirely in user space: a non-null address, a
/// non-empty length, no wrap-around, and an end at or below [`USER_PROBE_ADDRESS`].
#[must_use]
pub fn is_user_range(address: u64, len: u64) -> bool {
    if address == 0 || len == 0 {
        return false;
    }
    match address.checked_add(len) {
        Some(end) => end <= USER_PROBE_ADDRESS,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_ranges_are_accepted() {
        assert!(is_user_range(0x1000, 24));
        assert!(is_user_range(0x0000_7FF6_1234_0000, 16));
        assert!(
            is_user_range(USER_PROBE_ADDRESS - 24, 24),
            "ends at the limit"
        );
        assert!(is_user_range(1, 1));
    }

    #[test]
    fn kernel_wrapping_and_empty_ranges_are_refused() {
        // Kernel addresses.
        assert!(!is_user_range(0xFFFF_8000_0000_0000, 16));
        assert!(!is_user_range(0xFFFF_F780_0000_0000, 24));
        assert!(!is_user_range(USER_PROBE_ADDRESS, 1));
        // Starts in user space, ends beyond it.
        assert!(!is_user_range(USER_PROBE_ADDRESS - 23, 24));
        assert!(!is_user_range(0x1000, USER_PROBE_ADDRESS));
        // Wrap-around.
        assert!(!is_user_range(u64::MAX, 2));
        assert!(!is_user_range(u64::MAX - 7, 16));
        assert!(!is_user_range(0x1000, u64::MAX));
        // Null and empty.
        assert!(!is_user_range(0, 16));
        assert!(!is_user_range(0x1000, 0));
    }
}
