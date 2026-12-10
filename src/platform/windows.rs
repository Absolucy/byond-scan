// SPDX-License-Identifier: MPL-2.0
use super::LocatedModule;
use crate::module::AddressRange;
use std::{
	ffi::{CStr, OsString, c_char, c_void},
	os::windows::ffi::OsStringExt,
	path::PathBuf,
};

const MODULE_NAME: &CStr = c"byondcore.dll";
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010B;
const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
const IMAGE_REL_BASED_ABSOLUTE: u16 = 0;
const IMAGE_REL_BASED_HIGHLOW: u16 = 3;

unsafe extern "system" {
	fn GetModuleHandleA(name: *const c_char) -> usize;
	fn GetModuleFileNameW(module: usize, filename: *mut u16, size: u32) -> u32;
	fn GetProcAddress(module: usize, name: *const c_char) -> *const c_void;
}

/// finds the loaded `byondcore.dll` and reconstructs its non-writable sections
/// from the file on disk, with base relocations applied to the live base.
///
/// reading from disk keeps scans blind to detours another DLL already patched
/// into memory. if the file cannot be read or relocated, or is a different
/// build from the one loaded, falls back to copying
/// the loaded sections from live memory. either way, PE headers and writable
/// sections are left as zeros.
pub fn locate() -> Option<LocatedModule> {
	let base = unsafe { GetModuleHandleA(MODULE_NAME.as_ptr()) };
	if base == 0 {
		return None;
	}
	locate_from_disk(base).or_else(|| locate_from_memory(base))
}

fn locate_from_disk(base: usize) -> Option<LocatedModule> {
	let path = module_file_path(base)?;
	let file = std::fs::read(path).ok()?;
	// a loaded DLL can still be renamed aside and replaced (an update, say),
	// and then every byte we'd scan comes from the wrong build
	if file_build_stamp(&file)? != live_build_stamp(base) {
		return None;
	}
	build_pe_image(&file, base)
}

/// TimeDateStamp and SizeOfImage. the linker writes a new TimeDateStamp every
/// link (a content hash under /Brepro), so a different build won't match both.
fn file_build_stamp(file: &[u8]) -> Option<(u32, u32)> {
	let nt = usize::try_from(read_i32(file, 0x3C)?).ok()?;
	Some((read_u32(file, nt + 0x08)?, read_u32(file, nt + 0x50)?))
}

fn live_build_stamp(base: usize) -> (u32, u32) {
	unsafe {
		let nt = base + ((base + 0x3C) as *const i32).read_unaligned() as usize;
		(
			((nt + 0x08) as *const u32).read_unaligned(),
			((nt + 0x50) as *const u32).read_unaligned(),
		)
	}
}

fn locate_from_memory(base: usize) -> Option<LocatedModule> {
	unsafe {
		// IMAGE_DOS_HEADER.e_lfanew, an i32 at +0x3C, points at the NT headers
		let e_lfanew = ((base + 0x3C) as *const i32).read_unaligned();
		let nt = base + e_lfanew as usize;
		let section_count = ((nt + 0x06) as *const u16).read_unaligned() as usize;
		let optional_size = ((nt + 0x14) as *const u16).read_unaligned() as usize;
		// OptionalHeader starts 0x18 past the NT signature (4 sig + 0x14
		// FileHeader), and SizeOfImage is at OptionalHeader +0x38, so NT +0x50
		let len = ((nt + 0x50) as *const u32).read_unaligned() as usize;
		if len == 0 {
			return None;
		}
		let section_table = nt + 0x18 + optional_size;
		let mut executable = Vec::new();
		let mut writable = Vec::new();
		let mut image = vec![0u8; len];
		for index in 0..section_count {
			let section = section_table + index * 40;
			let virtual_size = ((section + 0x08) as *const u32).read_unaligned() as usize;
			let virtual_address = ((section + 0x0C) as *const u32).read_unaligned() as usize;
			let raw_size = ((section + 0x10) as *const u32).read_unaligned() as usize;
			let characteristics = ((section + 0x24) as *const u32).read_unaligned();
			let size = virtual_size.max(raw_size);
			if size == 0 {
				continue;
			}
			let range = AddressRange::new(base + virtual_address, size);
			if characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
				executable.push(range);
			}
			if characteristics & IMAGE_SCN_MEM_WRITE != 0 {
				// left as zeros. BYOND can be writing these from another
				// thread right now, so even copying them would be a race
				writable.push(range);
			} else if let Some(copy) = image.get_mut(virtual_address..) {
				let len = size.min(copy.len());
				let live = std::slice::from_raw_parts(range.start as *const u8, len);
				copy[..len].copy_from_slice(live);
			}
		}
		if executable.is_empty() || writable.is_empty() {
			return None;
		}
		Some(LocatedModule {
			base,
			range_start: base,
			scan_range: Box::leak(image.into_boxed_slice()),
			executable_ranges: Box::leak(executable.into_boxed_slice()),
			writable_ranges: Box::leak(writable.into_boxed_slice()),
		})
	}
}

pub fn find_export(sym: &CStr) -> *const c_void {
	let base = unsafe { GetModuleHandleA(MODULE_NAME.as_ptr()) };
	if base == 0 {
		return std::ptr::null();
	}
	unsafe { GetProcAddress(base, sym.as_ptr()) }
}

fn module_file_path(base: usize) -> Option<PathBuf> {
	let mut buf = vec![0u16; 260];
	loop {
		let len = unsafe { GetModuleFileNameW(base, buf.as_mut_ptr(), buf.len() as u32) } as usize;
		if len == 0 {
			return None;
		}
		if len < buf.len() {
			return Some(PathBuf::from(OsString::from_wide(&buf[..len])));
		}
		if buf.len() >= 32_768 {
			return None;
		}
		buf.resize(buf.len() * 2, 0);
	}
}

struct Section {
	virtual_address: usize,
	virtual_size: usize,
	raw_offset: usize,
	raw_size: usize,
	characteristics: u32,
}

impl Section {
	fn mapped_size(&self) -> usize {
		self.virtual_size.max(self.raw_size)
	}
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
	let slice = bytes.get(offset..offset + 2)?;
	Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
	let slice = bytes.get(offset..offset + 4)?;
	Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
	read_u32(bytes, offset).map(|v| v as i32)
}

fn rva_to_file_offset(sections: &[Section], rva: usize) -> Option<usize> {
	sections.iter().find_map(|s| {
		let rel = rva.checked_sub(s.virtual_address)?;
		(rel < s.raw_size).then(|| s.raw_offset.checked_add(rel))?
	})
}

fn build_pe_image(file: &[u8], base: usize) -> Option<LocatedModule> {
	if file.get(..2) != Some(b"MZ") {
		return None;
	}
	let e_lfanew = usize::try_from(read_i32(file, 0x3C)?).ok()?;
	if file.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
		return None;
	}
	let section_count = usize::from(read_u16(file, e_lfanew + 0x06)?);
	let optional_size = usize::from(read_u16(file, e_lfanew + 0x14)?);
	let opt = e_lfanew.checked_add(0x18)?;
	if read_u16(file, opt)? != IMAGE_NT_OPTIONAL_HDR32_MAGIC {
		return None;
	}
	let preferred_base = read_u32(file, opt + 0x1C)?;
	let size_of_image = read_u32(file, opt + 0x38)? as usize;
	if size_of_image == 0 {
		return None;
	}
	let num_rva_and_sizes = read_u32(file, opt + 0x5C)? as usize;
	let (reloc_rva, reloc_size) = if num_rva_and_sizes > IMAGE_DIRECTORY_ENTRY_BASERELOC {
		let dir = opt + 0x60 + IMAGE_DIRECTORY_ENTRY_BASERELOC * 8;
		(
			read_u32(file, dir)? as usize,
			read_u32(file, dir + 4)? as usize,
		)
	} else {
		(0, 0)
	};

	let section_table = opt.checked_add(optional_size)?;
	let mut sections = Vec::with_capacity(section_count);
	let mut executable = Vec::new();
	let mut writable = Vec::new();
	let mut image = vec![0u8; size_of_image];

	for index in 0..section_count {
		let entry = section_table.checked_add(index * 40)?;
		let section = Section {
			virtual_size: read_u32(file, entry + 0x08)? as usize,
			virtual_address: read_u32(file, entry + 0x0C)? as usize,
			raw_size: read_u32(file, entry + 0x10)? as usize,
			raw_offset: read_u32(file, entry + 0x14)? as usize,
			characteristics: read_u32(file, entry + 0x24)?,
		};
		let size = section.mapped_size();
		if size != 0 {
			let range = AddressRange::new(base.wrapping_add(section.virtual_address), size);
			if section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
				executable.push(range);
			}
			if section.characteristics & IMAGE_SCN_MEM_WRITE != 0 {
				// left as zeros. the file only has their starting values, and
				// the live fallback can't copy them without racing BYOND's
				// writes, so neither path includes them
				writable.push(range);
			} else if let Some(dst) = image.get_mut(section.virtual_address..) {
				let copy_len = section.raw_size.min(dst.len());
				let src =
					file.get(section.raw_offset..section.raw_offset.checked_add(copy_len)?)?;
				dst[..copy_len].copy_from_slice(src);
			}
		}
		sections.push(section);
	}

	if executable.is_empty() || writable.is_empty() {
		return None;
	}

	let delta = (base as u32).wrapping_sub(preferred_base);
	if delta != 0 && reloc_rva != 0 && reloc_size != 0 {
		apply_base_relocations(
			file, &sections, reloc_rva, reloc_size, base, delta, &writable, &mut image,
		)?;
	}

	Some(LocatedModule {
		base,
		range_start: base,
		scan_range: Box::leak(image.into_boxed_slice()),
		executable_ranges: Box::leak(executable.into_boxed_slice()),
		writable_ranges: Box::leak(writable.into_boxed_slice()),
	})
}

#[expect(clippy::too_many_arguments)]
fn apply_base_relocations(
	file: &[u8],
	sections: &[Section],
	reloc_rva: usize,
	reloc_size: usize,
	base: usize,
	delta: u32,
	writable: &[AddressRange],
	image: &mut [u8],
) -> Option<()> {
	let start = rva_to_file_offset(sections, reloc_rva)?;
	let end = start.checked_add(reloc_size)?;
	if end > file.len() {
		return None;
	}
	let mut pos = start;
	while pos + 8 <= end {
		let page_rva = read_u32(file, pos)? as usize;
		let block_size = read_u32(file, pos + 4)? as usize;
		if block_size < 8 || pos + block_size > end {
			return None;
		}
		let count = (block_size - 8) / 2;
		for i in 0..count {
			let entry = read_u16(file, pos + 8 + i * 2)?;
			let kind = entry >> 12;
			let offset = usize::from(entry & 0x0FFF);
			match kind {
				IMAGE_REL_BASED_ABSOLUTE => {}
				IMAGE_REL_BASED_HIGHLOW => {
					let rva = page_rva.checked_add(offset)?;
					let addr = base.wrapping_add(rva);
					if writable.iter().any(|w| w.contains(addr)) {
						continue;
					}
					let slot = image.get_mut(rva..rva.checked_add(4)?)?;
					let val = u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]);
					slot.copy_from_slice(&val.wrapping_add(delta).to_le_bytes());
				}
				_ => return None,
			}
		}
		pos += block_size;
	}
	Some(())
}

#[cfg(test)]
mod tests {
	use super::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE, build_pe_image};

	fn build_minimal_pe32(preferred_base: u32, code: &[u8], reloc_rvas: &[u32]) -> Vec<u8> {
		let mut file = vec![0u8; 0x800];
		// DOS header
		file[0..2].copy_from_slice(b"MZ");
		file[0x3C..0x40].copy_from_slice(&0x80i32.to_le_bytes());
		// NT headers at 0x80
		let nt = 0x80;
		file[nt..nt + 4].copy_from_slice(b"PE\0\0");
		file[nt + 0x06..nt + 0x08].copy_from_slice(&3u16.to_le_bytes()); // 3 sections
		let opt_size: u16 = 0xE0;
		file[nt + 0x14..nt + 0x16].copy_from_slice(&opt_size.to_le_bytes());
		let opt = nt + 0x18;
		file[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32
		file[opt + 0x1C..opt + 0x20].copy_from_slice(&preferred_base.to_le_bytes());
		file[opt + 0x38..opt + 0x3C].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
		file[opt + 0x5C..opt + 0x60].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

		let reloc_block_size = (8 + reloc_rvas.len() * 2) as u32;
		let dir5 = opt + 0x60 + 5 * 8;
		file[dir5..dir5 + 4].copy_from_slice(&0x3000u32.to_le_bytes());
		file[dir5 + 4..dir5 + 8].copy_from_slice(&reloc_block_size.to_le_bytes());

		let sec = opt + usize::from(opt_size);
		let mut write_sec =
			|idx: usize, vaddr: u32, vsize: u32, roff: u32, rsize: u32, chars: u32| {
				let off = sec + idx * 40;
				file[off + 0x08..off + 0x0C].copy_from_slice(&vsize.to_le_bytes());
				file[off + 0x0C..off + 0x10].copy_from_slice(&vaddr.to_le_bytes());
				file[off + 0x10..off + 0x14].copy_from_slice(&rsize.to_le_bytes());
				file[off + 0x14..off + 0x18].copy_from_slice(&roff.to_le_bytes());
				file[off + 0x24..off + 0x28].copy_from_slice(&chars.to_le_bytes());
			};
		// .text at rva 0x1000, file offset 0x200
		write_sec(
			0,
			0x1000,
			code.len() as u32,
			0x200,
			code.len() as u32,
			IMAGE_SCN_MEM_EXECUTE,
		);
		// .data at rva 0x2000, file offset 0x400
		write_sec(1, 0x2000, 0x100, 0x400, 0x100, IMAGE_SCN_MEM_WRITE);
		// .reloc at rva 0x3000, file offset 0x600
		write_sec(
			2,
			0x3000,
			reloc_block_size,
			0x600,
			reloc_block_size,
			0x4000_0000,
		);

		file[0x200..0x200 + code.len()].copy_from_slice(code);
		file[0x400..0x404].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

		// single reloc block for page 0x1000
		file[0x600..0x604].copy_from_slice(&0x1000u32.to_le_bytes());
		file[0x604..0x608].copy_from_slice(&reloc_block_size.to_le_bytes());
		for (i, &rva) in reloc_rvas.iter().enumerate() {
			let entry = (3u16 << 12) | ((rva - 0x1000) as u16);
			let pos = 0x608 + i * 2;
			file[pos..pos + 2].copy_from_slice(&entry.to_le_bytes());
		}
		file
	}

	#[test]
	fn pe_relocation_shifts_highlow_and_zeroes_writable() {
		// mov eax, [0x10002000]  -> A1 00 20 00 10
		let mut code = vec![0xA1, 0x00, 0x20, 0x00, 0x10, 0xC3];
		let file = build_minimal_pe32(0x1000_0000, &code, &[0x1001]);
		let live_base = 0x5000_0000usize;
		let located = build_pe_image(&file, live_base).expect("valid minimal PE32");

		assert_eq!(located.base, live_base);
		assert_eq!(located.range_start, live_base);
		// operand relocated from 0x10002000 to 0x50002000
		code[1..5].copy_from_slice(&0x5000_2000u32.to_le_bytes());
		assert_eq!(&located.scan_range[0x1000..0x1000 + code.len()], &code[..]);
		// writable section stays zeroed
		assert_eq!(&located.scan_range[0x2000..0x2004], &[0, 0, 0, 0]);
	}
}
