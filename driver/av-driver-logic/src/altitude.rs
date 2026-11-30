// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The test altitude of the minifilter and of its object callbacks (D-206, D-232).
//!
//! `324570.7` lies in the load-order group FSFilter Anti-Virus (320000–329998). It is **not
//! allocated by Microsoft**: it was chosen because no entry of Microsoft's list of allocated
//! altitudes uses it or its integer part, so it does not collide with a filter that is loaded
//! on a normal machine. The first test altitude, 328010, is the altitude of Microsoft
//! Defender's `WdFilter`; with Defender running the load failed with
//! `ERROR_FLT_INSTANCE_ALTITUDE_COLLISION`. A release needs an altitude allocated by
//! Microsoft; this one is for the test-signing VM and the disposable CI runner only.
//!
//! The same text is in `driver/openav.inf` (`Instance1.Altitude`) and `driver/vm/common.ps1`
//! (`$Altitude`); the test below keeps the three in step.

/// The altitude as text.
pub const ALTITUDE: &str = "324570.7";

/// [`ALTITUDE`] in UTF-16, as `ObRegisterCallbacks` takes it (no terminator).
pub const ALTITUDE_UTF16: [u16; 8] = [
    b'3' as u16,
    b'2' as u16,
    b'4' as u16,
    b'5' as u16,
    b'7' as u16,
    b'0' as u16,
    b'.' as u16,
    b'7' as u16,
];

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn utf16_form_is_the_text() {
        assert!(ALTITUDE.encode_utf16().eq(ALTITUDE_UTF16.iter().copied()));
    }

    /// In the anti-virus range, and not Defender's altitude.
    #[test]
    fn altitude_is_in_the_anti_virus_range_and_not_defenders() {
        let integer: u32 = ALTITUDE.split('.').next().unwrap().parse().unwrap();
        assert!((320_000..=329_998).contains(&integer));
        assert_ne!(integer, 328_010, "WdFilter");
        assert!(ALTITUDE.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    }

    /// The INF and the VM scripts name the same altitude, and the old one is gone.
    #[test]
    fn inf_and_scripts_use_the_same_altitude() {
        let inf = include_str!("../../openav.inf");
        let common = include_str!("../../vm/common.ps1");
        assert!(inf.contains(&std::format!("Instance1.Altitude = \"{ALTITUDE}\"")));
        assert!(common.contains(&std::format!("$script:Altitude = '{ALTITUDE}'")));
        for text in [inf, common] {
            assert!(!text.contains("328010"));
        }
    }
}
