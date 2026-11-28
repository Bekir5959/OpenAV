//! Windows sensors. Everything that touches Win32 lives here; parsing and decisions are in the
//! platform-neutral modules of the crate.

pub mod arrival;
pub mod dirwatch;
mod io;
pub mod usn_sensor;
