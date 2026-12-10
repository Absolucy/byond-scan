// SPDX-License-Identifier: MPL-2.0
use super::LocatedModule;
use crate::module::AddressRange;
use std::{
	collections::HashMap,
	ffi::{CStr, CString, OsStr, c_void},
	mem::offset_of,
	os::unix::ffi::OsStrExt,
	path::{Path, PathBuf},
};

const MODULE_NAME: &[u8] = b"libbyond.so";

const ELFMAG: &[u8; 4] = b"\x7fELF";
const ELFCLASS32: u8 = 1;
const ELFDATA2LSB: u8 = 1;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;

const DT_NULL: i32 = 0;
const DT_STRTAB: i32 = 5;
const DT_SYMTAB: i32 = 6;
const DT_REL: i32 = 17;
const DT_RELSZ: i32 = 18;
const DT_VERSYM: i32 = 0x6fff_fff0u32 as i32;
const DT_VERNEED: i32 = 0x6fff_fffeu32 as i32;
const DT_VERNEEDNUM: i32 = 0x6fff_ffffu32 as i32;

const SHN_UNDEF: u16 = 0;
const STB_LOCAL: u8 = 0;
const STB_WEAK: u8 = 2;
const STV_DEFAULT: u8 = 0;

const R_386_NONE: u8 = 0;
const R_386_32: u8 = 1;
const R_386_PC32: u8 = 2;
const R_386_RELATIVE: u8 = 8;
const R_386_TLS_TPOFF: u8 = 14;

/// finds the loaded `libbyond.so` and reconstructs its executable segment from
/// the file on disk, with dynamic text relocations applied to the live mapping.
///
/// reading from disk keeps scans blind to detours another library already
/// patched into memory. if the file cannot be read or relocated, or is a
/// different build from the one loaded, falls back to copying the loaded
/// executable segment from live memory.
pub fn locate() -> Option<LocatedModule> {
	let seg = find_segment()?;
	let scan_range = locate_from_disk(&seg).unwrap_or_else(|| {
		let live = unsafe {
			std::slice::from_raw_parts(seg.exec_range.start as *const u8, seg.exec_range.len())
		};
		live.to_vec()
	});
	Some(LocatedModule {
		base: seg.base,
		range_start: seg.exec_range.start,
		scan_range: Box::leak(scan_range.into_boxed_slice()),
		executable_ranges: seg.executable_ranges,
		writable_ranges: seg.writable_ranges,
	})
}

fn locate_from_disk(seg: &Segment) -> Option<Vec<u8>> {
	let file = read_module_file(seg)?;
	let mut resolver = LiveResolver::new(seg.path.clone(), seg.tls_modid, seg.tls_data);
	build_elf_exec_segment(&file, &seg.loads, seg.base, &mut resolver)
}

pub fn find_export(sym: &CStr) -> *const c_void {
	// the null handle searches the already-loaded process image
	unsafe { libc::dlsym(std::ptr::null_mut(), sym.as_ptr()) }
}

struct Segment {
	base: usize,
	exec_range: AddressRange,
	executable_ranges: &'static [AddressRange],
	writable_ranges: &'static [AddressRange],
	loads: Vec<LoadSegment>,
	path: CString,
	tls_modid: usize,
	tls_data: *mut c_void,
}

extern "C" fn phdr_cb(info: *mut libc::dl_phdr_info, size: usize, data: *mut c_void) -> i32 {
	unsafe {
		let info = &*info;
		let name = CStr::from_ptr(info.dlpi_name);
		if !name.to_bytes().ends_with(MODULE_NAME) {
			return 0;
		}
		let out = &mut *(data as *mut Option<Segment>);
		let base = info.dlpi_addr as usize;
		let headers = std::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
		let executable: Vec<AddressRange> = headers
			.iter()
			.filter(|p| p.p_type == libc::PT_LOAD && p.p_flags & libc::PF_X != 0)
			.map(|p| AddressRange::new(base + p.p_vaddr as usize, p.p_memsz as usize))
			.collect();
		let writable: Vec<AddressRange> = headers
			.iter()
			.filter(|p| p.p_type == libc::PT_LOAD && p.p_flags & libc::PF_W != 0)
			.map(|p| AddressRange::new(base + p.p_vaddr as usize, p.p_memsz as usize))
			.collect();
		let loads = headers
			.iter()
			.filter(|p| p.p_type == libc::PT_LOAD)
			.map(|p| LoadSegment {
				offset: p.p_offset as usize,
				vaddr: p.p_vaddr as usize,
				filesz: p.p_filesz as usize,
				memsz: p.p_memsz as usize,
			})
			.collect();
		let has_tls_modid =
			size >= offset_of!(libc::dl_phdr_info, dlpi_tls_modid) + size_of::<usize>();
		let has_tls_data =
			size >= offset_of!(libc::dl_phdr_info, dlpi_tls_data) + size_of::<*mut c_void>();
		if let Some(exec_range) = executable.first().copied()
			&& !writable.is_empty()
		{
			*out = Some(Segment {
				base,
				exec_range,
				executable_ranges: Box::leak(executable.into_boxed_slice()),
				writable_ranges: Box::leak(writable.into_boxed_slice()),
				loads,
				path: name.to_owned(),
				tls_modid: if has_tls_modid {
					info.dlpi_tls_modid
				} else {
					0
				},
				tls_data: if has_tls_data {
					info.dlpi_tls_data
				} else {
					std::ptr::null_mut()
				},
			});
		}
		1
	}
}

fn find_segment() -> Option<Segment> {
	let mut found: Option<Segment> = None;
	unsafe {
		libc::dl_iterate_phdr(Some(phdr_cb), (&mut found as *mut Option<Segment>).cast());
	}
	found
}

fn read_module_file(seg: &Segment) -> Option<Vec<u8>> {
	let path = Path::new(OsStr::from_bytes(seg.path.as_bytes()));
	if let Ok(bytes) = std::fs::read(path) {
		return Some(bytes);
	}
	// dlpi_name can be relative and break if the process chdir'd after load;
	// /proc/self/maps always holds the canonical path for the mapped file
	let path = path_from_proc_maps(seg.exec_range.start)?;
	std::fs::read(path).ok()
}

fn path_from_proc_maps(addr: usize) -> Option<PathBuf> {
	let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
	for line in maps.lines() {
		let (range, rest) = line.split_once(' ')?;
		let (start, end) = range.split_once('-')?;
		let start = usize::from_str_radix(start, 16).ok()?;
		let end = usize::from_str_radix(end, 16).ok()?;
		if !(start <= addr && addr < end) {
			continue;
		}
		let path_start = rest.find('/')?;
		return Some(PathBuf::from(rest[path_start..].trim_end()));
	}
	None
}

trait RelocResolver {
	fn resolve_symbol(&mut self, name: &CStr, version: Option<&CStr>) -> Option<usize>;
	fn tls_tpoff(&mut self) -> Option<i32>;
}

struct LiveResolver {
	path: CString,
	self_handle: Option<*mut c_void>,
	tls_modid: usize,
	tls_data: *mut c_void,
	cached_tpoff: Option<Option<i32>>,
}

impl LiveResolver {
	fn new(path: CString, tls_modid: usize, tls_data: *mut c_void) -> Self {
		Self {
			path,
			self_handle: None,
			tls_modid,
			tls_data,
			cached_tpoff: None,
		}
	}

	fn self_handle(&mut self) -> *mut c_void {
		*self.self_handle.get_or_insert_with(|| unsafe {
			libc::dlopen(self.path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_NOLOAD)
		})
	}
}

impl Drop for LiveResolver {
	fn drop(&mut self) {
		if let Some(handle) = self.self_handle
			&& !handle.is_null()
		{
			unsafe {
				libc::dlclose(handle);
			}
		}
	}
}

impl RelocResolver for LiveResolver {
	fn resolve_symbol(&mut self, name: &CStr, version: Option<&CStr>) -> Option<usize> {
		let ptr = lookup_symbol(libc::RTLD_DEFAULT, name, version);
		if !ptr.is_null() {
			return Some(ptr as usize);
		}
		let handle = self.self_handle();
		if !handle.is_null() {
			let ptr = lookup_symbol(handle, name, version);
			if !ptr.is_null() {
				return Some(ptr as usize);
			}
		}
		None
	}

	fn tls_tpoff(&mut self) -> Option<i32> {
		*self.cached_tpoff.get_or_insert_with(|| {
			let tp = thread_pointer()?;
			let tls_block = if !self.tls_data.is_null() {
				self.tls_data
			} else if self.tls_modid != 0 {
				tls_block_for_modid(self.tls_modid)?
			} else {
				return None;
			};
			Some((tls_block as usize).wrapping_sub(tp) as i32)
		})
	}
}

fn lookup_symbol(handle: *mut c_void, name: &CStr, version: Option<&CStr>) -> *mut c_void {
	unsafe {
		#[cfg(target_env = "gnu")]
		if let Some(ver) = version {
			return libc::dlvsym(handle, name.as_ptr(), ver.as_ptr());
		}
		#[cfg(not(target_env = "gnu"))]
		let _ = version;
		libc::dlsym(handle, name.as_ptr())
	}
}

#[repr(C)]
struct TlsIndex {
	ti_module: u32,
	ti_offset: u32,
}

fn tls_block_for_modid(modid: usize) -> Option<*mut c_void> {
	let sym = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"__tls_get_addr".as_ptr()) };
	if sym.is_null() {
		return None;
	}
	let tls_get_addr: extern "C" fn(*mut TlsIndex) -> *mut c_void =
		unsafe { std::mem::transmute(sym) };
	let mut index = TlsIndex {
		ti_module: u32::try_from(modid).ok()?,
		ti_offset: 0,
	};
	let block = tls_get_addr(&mut index);
	(!block.is_null()).then_some(block)
}

#[cfg(target_arch = "x86")]
fn thread_pointer() -> Option<usize> {
	let tp: usize;
	unsafe {
		std::arch::asm!("mov {}, gs:0", out(reg) tp, options(pure, readonly, nostack));
	}
	Some(tp)
}

#[cfg(not(target_arch = "x86"))]
fn thread_pointer() -> Option<usize> {
	None
}

#[derive(Debug, PartialEq)]
struct LoadSegment {
	offset: usize,
	vaddr: usize,
	filesz: usize,
	memsz: usize,
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
	let slice = bytes.get(offset..offset + 2)?;
	Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
	let slice = bytes.get(offset..offset + 4)?;
	Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_cstr(bytes: &[u8], offset: usize) -> Option<&CStr> {
	let tail = bytes.get(offset..)?;
	let nul = tail.iter().position(|&b| b == 0)?;
	CStr::from_bytes_with_nul(&tail[..=nul]).ok()
}

fn vaddr_to_offset(loads: &[LoadSegment], vaddr: usize) -> Option<usize> {
	loads.iter().find_map(|seg| {
		let rel = vaddr.checked_sub(seg.vaddr)?;
		(rel < seg.filesz).then(|| seg.offset.checked_add(rel))?
	})
}

fn build_elf_exec_segment(
	file: &[u8],
	live_loads: &[LoadSegment],
	base: usize,
	resolver: &mut dyn RelocResolver,
) -> Option<Vec<u8>> {
	if file.get(..4) != Some(ELFMAG) || *file.get(4)? != ELFCLASS32 || *file.get(5)? != ELFDATA2LSB
	{
		return None;
	}
	let phoff = read_u32(file, 0x1C)? as usize;
	let phentsize = usize::from(read_u16(file, 0x2A)?);
	let phnum = usize::from(read_u16(file, 0x2C)?);
	if phentsize < 32 {
		return None;
	}

	let mut loads = Vec::new();
	let mut exec: Option<LoadSegment> = None;
	let mut dynamic: Option<(usize, usize)> = None;
	for i in 0..phnum {
		let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
		let p_type = read_u32(file, off)?;
		let p_offset = read_u32(file, off + 4)? as usize;
		let p_vaddr = read_u32(file, off + 8)? as usize;
		let p_filesz = read_u32(file, off + 16)? as usize;
		let p_memsz = read_u32(file, off + 20)? as usize;
		let p_flags = read_u32(file, off + 24)?;
		if p_type == PT_LOAD {
			if p_flags & PF_X != 0 && exec.is_none() {
				exec = Some(LoadSegment {
					offset: p_offset,
					vaddr: p_vaddr,
					filesz: p_filesz,
					memsz: p_memsz,
				});
			}
			loads.push(LoadSegment {
				offset: p_offset,
				vaddr: p_vaddr,
				filesz: p_filesz,
				memsz: p_memsz,
			});
		} else if p_type == PT_DYNAMIC {
			dynamic = Some((p_offset, p_filesz));
		}
	}

	// the path can point at a newer libbyond than the one mapped (an update
	// replaced it while the server ran), and then every byte we'd scan is from
	// the wrong build. a different build would need every segment to come out
	// the exact same size to get past this
	if loads != live_loads {
		return None;
	}

	let exec = exec?;
	let mut buf = vec![0u8; exec.memsz];
	let copy_len = exec.filesz.min(buf.len());
	let src = file.get(exec.offset..exec.offset.checked_add(copy_len)?)?;
	buf[..copy_len].copy_from_slice(src);

	let Some((dyn_off, dyn_sz)) = dynamic else {
		return Some(buf);
	};

	let mut rel_va = None;
	let mut rel_sz = 0usize;
	let mut symtab_va = None;
	let mut strtab_va = None;
	let mut versym_va = None;
	let mut verneed_va = None;
	let mut verneed_num = 0usize;

	let dyn_end = dyn_off.checked_add(dyn_sz)?;
	let mut pos = dyn_off;
	while pos + 8 <= dyn_end {
		let tag = read_u32(file, pos)? as i32;
		let val = read_u32(file, pos + 4)? as usize;
		if tag == DT_NULL {
			break;
		}
		match tag {
			DT_REL => rel_va = Some(val),
			DT_RELSZ => rel_sz = val,
			DT_SYMTAB => symtab_va = Some(val),
			DT_STRTAB => strtab_va = Some(val),
			DT_VERSYM => versym_va = Some(val),
			DT_VERNEED => verneed_va = Some(val),
			DT_VERNEEDNUM => verneed_num = val,
			_ => {}
		}
		pos += 8;
	}

	let Some(rel_va) = rel_va else {
		return Some(buf);
	};
	if rel_sz == 0 {
		return Some(buf);
	}

	let rel_off = vaddr_to_offset(&loads, rel_va)?;
	let sym_off = symtab_va.and_then(|va| vaddr_to_offset(&loads, va));
	let str_off = strtab_va.and_then(|va| vaddr_to_offset(&loads, va));
	let versym_off = versym_va.and_then(|va| vaddr_to_offset(&loads, va));
	let ver_names = match (verneed_va, str_off) {
		(Some(va), Some(str_off)) if verneed_num > 0 => {
			parse_verneed(file, vaddr_to_offset(&loads, va)?, verneed_num, str_off)?
		}
		_ => Vec::new(),
	};

	let mut sym_cache: HashMap<u32, usize> = HashMap::new();
	let exec_end = exec.vaddr.checked_add(exec.memsz)?;
	let rel_count = rel_sz / 8;

	for i in 0..rel_count {
		let entry_off = rel_off.checked_add(i * 8)?;
		let r_offset = read_u32(file, entry_off)? as usize;
		let r_info = read_u32(file, entry_off + 4)?;
		if r_offset < exec.vaddr || r_offset.checked_add(4)? > exec_end {
			continue;
		}
		let rtype = (r_info & 0xFF) as u8;
		let sym_idx = r_info >> 8;
		let slot_off = r_offset - exec.vaddr;
		let addend = u32::from_le_bytes([
			buf[slot_off],
			buf[slot_off + 1],
			buf[slot_off + 2],
			buf[slot_off + 3],
		]);

		let value = match rtype {
			R_386_NONE => continue,
			R_386_RELATIVE => (base as u32).wrapping_add(addend),
			R_386_TLS_TPOFF => {
				// only offsets into libbyond's own TLS block are handled. a
				// named symbol can live in another module's block, so leave
				// that to the live copy. 516.1687 has none
				if sym_idx != 0 {
					return None;
				}
				let tpoff = resolver.tls_tpoff()?;
				addend.wrapping_add(tpoff as u32)
			}
			R_386_32 | R_386_PC32 => {
				let s_addr = if let Some(&cached) = sym_cache.get(&sym_idx) {
					cached
				} else {
					let resolved = resolve_elf_symbol(
						file, sym_off?, str_off?, versym_off, &ver_names, sym_idx, base, resolver,
					)?;
					sym_cache.insert(sym_idx, resolved);
					resolved
				};
				if rtype == R_386_32 {
					(s_addr as u32).wrapping_add(addend)
				} else {
					let p_addr = (base.wrapping_add(r_offset)) as u32;
					(s_addr as u32).wrapping_add(addend).wrapping_sub(p_addr)
				}
			}
			_ => return None,
		};
		buf[slot_off..slot_off + 4].copy_from_slice(&value.to_le_bytes());
	}

	Some(buf)
}

fn parse_verneed<'a>(
	file: &'a [u8],
	verneed_off: usize,
	verneed_num: usize,
	str_off: usize,
) -> Option<Vec<Option<&'a CStr>>> {
	let mut names: Vec<Option<&'a CStr>> = Vec::new();
	let mut vn_off = verneed_off;
	for _ in 0..verneed_num {
		let vn_cnt = usize::from(read_u16(file, vn_off + 2)?);
		let vn_aux = read_u32(file, vn_off + 8)? as usize;
		let vn_next = read_u32(file, vn_off + 12)? as usize;
		let mut aux_off = vn_off.checked_add(vn_aux)?;
		for _ in 0..vn_cnt {
			let vna_other = usize::from(read_u16(file, aux_off + 6)? & 0x7FFF);
			let vna_name = read_u32(file, aux_off + 8)? as usize;
			let vna_next = read_u32(file, aux_off + 12)? as usize;
			let ver = read_cstr(file, str_off.checked_add(vna_name)?)?;
			if vna_other >= names.len() {
				names.resize(vna_other + 1, None);
			}
			names[vna_other] = Some(ver);
			if vna_next == 0 {
				break;
			}
			aux_off = aux_off.checked_add(vna_next)?;
		}
		if vn_next == 0 {
			break;
		}
		vn_off = vn_off.checked_add(vn_next)?;
	}
	Some(names)
}

#[expect(clippy::too_many_arguments)]
fn resolve_elf_symbol(
	file: &[u8],
	sym_off: usize,
	str_off: usize,
	versym_off: Option<usize>,
	ver_names: &[Option<&CStr>],
	sym_idx: u32,
	base: usize,
	resolver: &mut dyn RelocResolver,
) -> Option<usize> {
	let entry = sym_off.checked_add((sym_idx as usize).checked_mul(16)?)?;
	let st_name = read_u32(file, entry)? as usize;
	let st_value = read_u32(file, entry + 4)? as usize;
	let st_info = *file.get(entry + 12)?;
	let st_other = *file.get(entry + 13)?;
	let st_shndx = read_u16(file, entry + 14)?;
	let bind = st_info >> 4;
	let visibility = st_other & 0x3;

	if st_shndx != SHN_UNDEF {
		if bind == STB_LOCAL || visibility != STV_DEFAULT {
			return Some(base.wrapping_add(st_value));
		}
		let name = read_cstr(file, str_off.checked_add(st_name)?)?;
		return Some(
			resolver
				.resolve_symbol(name, None)
				.unwrap_or_else(|| base.wrapping_add(st_value)),
		);
	}

	let name = read_cstr(file, str_off.checked_add(st_name)?)?;
	let version = versym_off.and_then(|off| {
		let idx = usize::from(read_u16(file, off.checked_add((sym_idx as usize) * 2)?)? & 0x7FFF);
		(idx > 1).then(|| ver_names.get(idx).copied().flatten())?
	});
	match resolver.resolve_symbol(name, version) {
		Some(addr) => Some(addr),
		None if bind == STB_WEAK => Some(0),
		None => None,
	}
}

#[cfg(test)]
mod tests {
	use super::{
		DT_NULL, DT_REL, DT_RELSZ, DT_STRTAB, DT_SYMTAB, ELFCLASS32, ELFDATA2LSB, ELFMAG,
		LoadSegment, PF_X, PT_DYNAMIC, PT_LOAD, R_386_32, R_386_PC32, R_386_RELATIVE,
		R_386_TLS_TPOFF, RelocResolver, build_elf_exec_segment,
	};
	use std::ffi::CStr;

	struct FakeResolver {
		ext_addr: usize,
		tpoff: i32,
	}

	impl RelocResolver for FakeResolver {
		fn resolve_symbol(&mut self, name: &CStr, _version: Option<&CStr>) -> Option<usize> {
			(name == c"ext_fn").then_some(self.ext_addr)
		}

		fn tls_tpoff(&mut self) -> Option<i32> {
			Some(self.tpoff)
		}
	}

	fn minimal_elf_loads() -> Vec<LoadSegment> {
		vec![
			LoadSegment {
				offset: 0,
				vaddr: 0,
				filesz: 0x1000,
				memsz: 0x1000,
			},
			LoadSegment {
				offset: 0x1000,
				vaddr: 0x1000,
				filesz: 0x20,
				memsz: 0x20,
			},
		]
	}

	fn minimal_elf() -> Vec<u8> {
		let mut file = vec![0u8; 0x2000];
		// ELF32 header
		file[0..4].copy_from_slice(ELFMAG);
		file[4] = ELFCLASS32;
		file[5] = ELFDATA2LSB;
		file[0x1C..0x20].copy_from_slice(&0x34u32.to_le_bytes()); // e_phoff
		file[0x2A..0x2C].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
		file[0x2C..0x2E].copy_from_slice(&3u16.to_le_bytes()); // e_phnum

		let mut write_phdr =
			|idx: usize, p_type: u32, off: u32, vaddr: u32, sz: u32, flags: u32| {
				let p = 0x34 + idx * 32;
				file[p..p + 4].copy_from_slice(&p_type.to_le_bytes());
				file[p + 4..p + 8].copy_from_slice(&off.to_le_bytes());
				file[p + 8..p + 12].copy_from_slice(&vaddr.to_le_bytes());
				file[p + 16..p + 20].copy_from_slice(&sz.to_le_bytes());
				file[p + 20..p + 24].copy_from_slice(&sz.to_le_bytes());
				file[p + 24..p + 28].copy_from_slice(&flags.to_le_bytes());
			};
		// metadata PT_LOAD at 0x0..0x1000
		write_phdr(0, PT_LOAD, 0x0, 0x0, 0x1000, 4);
		// exec PT_LOAD at 0x1000..0x1020
		write_phdr(1, PT_LOAD, 0x1000, 0x1000, 0x20, PF_X | 4);
		// PT_DYNAMIC at 0x200
		write_phdr(2, PT_DYNAMIC, 0x200, 0x200, 0x40, 4);

		// .dynstr at 0x300: "\0ext_fn\0"
		file[0x300..0x308].copy_from_slice(b"\0ext_fn\0");
		// .dynsym at 0x400: sym 0 = null, sym 1 = undefined global "ext_fn"
		let sym1 = 0x410;
		file[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes()); // st_name = 1
		file[sym1 + 12] = 0x12; // STB_GLOBAL | STT_FUNC

		// .rel.dyn at 0x500: 4 entries
		let mut write_rel = |idx: usize, r_offset: u32, sym: u32, rtype: u8| {
			let p = 0x500 + idx * 8;
			let r_info = (sym << 8) | u32::from(rtype);
			file[p..p + 4].copy_from_slice(&r_offset.to_le_bytes());
			file[p + 4..p + 8].copy_from_slice(&r_info.to_le_bytes());
		};
		write_rel(0, 0x1000, 0, R_386_RELATIVE);
		write_rel(1, 0x1004, 1, R_386_32);
		write_rel(2, 0x1008, 1, R_386_PC32);
		write_rel(3, 0x100C, 0, R_386_TLS_TPOFF);

		// PT_DYNAMIC at 0x200
		let mut write_dyn = |idx: usize, tag: i32, val: u32| {
			let p = 0x200 + idx * 8;
			file[p..p + 4].copy_from_slice(&tag.to_le_bytes());
			file[p + 4..p + 8].copy_from_slice(&val.to_le_bytes());
		};
		write_dyn(0, DT_STRTAB, 0x300);
		write_dyn(1, DT_SYMTAB, 0x400);
		write_dyn(2, DT_REL, 0x500);
		write_dyn(3, DT_RELSZ, 32);
		write_dyn(4, DT_NULL, 0);

		// Addends in exec segment at 0x1000
		file[0x1000..0x1004].copy_from_slice(&0x0000_0123u32.to_le_bytes()); // RELATIVE
		file[0x1004..0x1008].copy_from_slice(&0x0000_0004u32.to_le_bytes()); // R_386_32
		file[0x1008..0x100C].copy_from_slice(&0xFFFF_FFFCu32.to_le_bytes()); // R_386_PC32 (-4)
		file[0x100C..0x1010].copy_from_slice(&0x0000_0008u32.to_le_bytes()); // TLS_TPOFF
		file
	}

	fn fake_resolver() -> FakeResolver {
		FakeResolver {
			ext_addr: 0xF500_0000,
			tpoff: -0x100,
		}
	}

	#[test]
	fn elf_relocations_apply_relative_32_pc32_and_tls() {
		let file = minimal_elf();
		let base = 0xF000_0000usize;
		let out = build_elf_exec_segment(&file, &minimal_elf_loads(), base, &mut fake_resolver())
			.expect("valid minimal ELF32");

		let got = |off: usize| u32::from_le_bytes(out[off..off + 4].try_into().unwrap());
		assert_eq!(got(0x00), 0xF000_0123);
		assert_eq!(got(0x04), 0xF500_0004);
		// S + A - P = 0xF500_0000 + (-4) - (0xF000_0000 + 0x1008) = 0x04FF_EFF4
		assert_eq!(got(0x08), 0x04FF_EFF4);
		assert_eq!(got(0x0C), 0xFFFF_FF08);
	}

	#[test]
	fn elf_from_a_different_build_is_refused() {
		let file = minimal_elf();
		let mut live = minimal_elf_loads();
		live[1].filesz += 0x10;
		live[1].memsz += 0x10;
		assert_eq!(
			build_elf_exec_segment(&file, &live, 0xF000_0000, &mut fake_resolver()),
			None
		);
	}
}
