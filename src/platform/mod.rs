// SPDX-License-Identifier: MPL-2.0
//! the only place that talks to the OS loader. everything else in the crate
//! gets to have zero `#[cfg]` because of it.

use crate::module::AddressRange;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::{find_export, locate};

#[cfg(not(target_os = "windows"))]
mod linux;
#[cfg(not(target_os = "windows"))]
pub use linux::{find_export, locate};

pub(crate) struct LocatedModule {
	pub base: usize,
	/// the live address that `scan_range[0]` stands for.
	pub range_start: usize,
	/// clean module bytes read from disk and relocated to the live base, never
	/// a slice over live memory. hooks patched into memory by earlier DLLs do
	/// not show up here, and BYOND's own writes cannot race with scanning.
	pub scan_range: &'static [u8],
	pub executable_ranges: &'static [AddressRange],
	pub writable_ranges: &'static [AddressRange],
}
