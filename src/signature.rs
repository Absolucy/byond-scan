// SPDX-License-Identifier: MPL-2.0
use crate::{
	error::{Error, Result},
	module::Module,
};
/// what to do with a mask match to get an address out of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureTreatment {
	/// the match is the address.
	NoOffset,
	/// read the 32-bit value sitting `n` bytes into the match.
	OffsetByInt(isize),
	/// the match starts with a `call`. you get the function it calls.
	OffsetByCall,
	/// start at an earlier landmark instead of at the match itself.
	///
	/// for a function whose only distinctive bytes are near its end. the main
	/// mask pins down the function, then this walks back to a landmark
	/// (normally the first instructions of the function), so the result still
	/// means "the start of the function". everything that counts
	/// instructions from there assumes that.
	///
	/// why a second mask and not a fixed distance: the gap moves. one real
	/// BYOND function grew an extra check between builds, which pushed its
	/// distinctive bytes from 6 bytes past the start to 9. searching for the
	/// landmark soaks that up.
	///
	/// the landmark has to match exactly once in the `window` bytes before
	/// the main match. so walking back into the function next door is a loud
	/// error, not a quiet wrong answer.
	RewindTo { mask: &'static str, window: usize },
}

pub struct Signature {
	pub treatment: SignatureTreatment,
	pub bytes: Vec<Option<u8>>,
}

impl Signature {
	/// takes a mask of hex bytes separated by spaces, like `"A1 ?? ?? ?? ??"`.
	#[must_use]
	pub fn new(treatment: SignatureTreatment, mask: &str) -> Self {
		Self {
			treatment,
			bytes: parse_mask(mask),
		}
	}

	/// finds the one match and applies the treatment. zero matches or more
	/// than one is an error.
	pub fn find(&self, module: &Module, name: &'static str) -> Result<usize> {
		let hit = unique_match(module.range(), &self.bytes, name)?;
		let addr = module.range_start() + hit;
		self.apply(module, addr, name)
	}

	/// every match, in address order, each with the treatment applied. for a
	/// mask that is meant to hit several sites, so the caller checks the count.
	pub fn find_all(&self, module: &Module, name: &'static str) -> Result<Vec<usize>> {
		match_offsets(module.range(), &self.bytes)
			.map(|hit| self.apply(module, module.range_start() + hit, name))
			.collect()
	}

	fn apply(&self, module: &Module, addr: usize, name: &'static str) -> Result<usize> {
		match self.treatment {
			SignatureTreatment::NoOffset => Ok(addr),
			SignatureTreatment::OffsetByInt(n) => {
				// BYOND is 32-bit, so the operand is always a 4-byte pointer
				read_dword(module, (addr as isize + n) as usize, name).map(|v| v as usize)
			}
			SignatureTreatment::OffsetByCall => {
				let rel = read_dword(module, addr + 1, name)? as i32;
				Ok((addr + 5).wrapping_add_signed(rel as isize))
			}
			SignatureTreatment::RewindTo { mask, window } => {
				let landmark = parse_mask(mask);
				let end = addr
					.checked_sub(module.range_start())
					.ok_or(Error::NotFound(name))?;
				let start = end.saturating_sub(window);
				let hay = module
					.range()
					.get(start..end)
					.ok_or(Error::NotFound(name))?;
				let hit = unique_match(hay, &landmark, name)?;
				Ok(module.range_start() + start + hit)
			}
		}
	}
}

/// reads 4 bytes out of the module's byte slice. it never dereferences
/// `address` itself.
///
/// a module built from a file doesn't really live at the addresses it
/// claims, so `address` points at nothing. going through the slice also
/// means a read near the end can't run off it.
fn read_dword(module: &Module, address: usize, name: &'static str) -> Result<u32> {
	let range = module.range();
	let offset = address
		.checked_sub(module.range_start())
		.ok_or(Error::NotFound(name))?;
	let bytes = range
		.get(offset..offset + 4)
		.ok_or(Error::NotFound(name))?
		.try_into()
		.map_err(|_| Error::NotFound(name))?;
	Ok(u32::from_le_bytes(bytes))
}

/// turns a mask string into bytes, with `None` for each `??`. heads up: a
/// token that isn't valid hex also becomes a wildcard, not an error.
#[must_use]
pub fn parse_mask(mask: &str) -> Vec<Option<u8>> {
	mask.split_whitespace()
		.map(|tok| match tok {
			"??" => None,
			_ => u8::from_str_radix(tok, 16).ok(),
		})
		.collect()
}

/// finds the one place the mask matches. no match and two matches are both
/// errors.
fn unique_match(haystack: &[u8], sig: &[Option<u8>], name: &'static str) -> Result<usize> {
	let mut hits = match_offsets(haystack, sig);
	let found = hits.next().ok_or(Error::NotFound(name))?;
	match hits.next() {
		Some(_) => Err(Error::Ambiguous(name)),
		None => Ok(found),
	}
}

/// how many starting offsets get screened at once. 32 so one block's results
/// fit in a `u32`.
const LANES: usize = 32;

/// every offset where the mask matches. an empty mask matches nowhere.
///
/// offsets get screened a block at a time on the mask's first and last
/// literal bytes, and only the ones passing both get the full check. those
/// two are as far apart as the mask allows, so it's rare for both to match by
/// chance, and comparing a fixed-size block is a loop LLVM turns into SIMD.
/// on libbyond 516.1687 with byond-catalog's 208 Linux masks that's ~17x
/// faster than checking every offset, at the plain i686 SSE2 baseline.
fn match_offsets<'a>(
	haystack: &'a [u8],
	sig: &'a [Option<u8>],
) -> impl Iterator<Item = usize> + 'a {
	let starts = match haystack.len().checked_sub(sig.len()) {
		Some(last) if !sig.is_empty() => last + 1,
		_ => 0,
	};
	let mut literals = sig.iter().enumerate().filter_map(|(i, b)| Some((i, (*b)?)));
	let first = literals.next();
	let ends = first.map(|first| (first, literals.next_back().unwrap_or(first)));
	// the block whose lanes are in `bits`, and the next block to screen
	let mut block = 0;
	let mut next = 0;
	let mut bits = 0u32;
	std::iter::from_fn(move || {
		loop {
			while bits != 0 {
				let start = block + bits.trailing_zeros() as usize;
				bits &= bits - 1;
				if start < starts
					&& sig
						.iter()
						.zip(&haystack[start..])
						.all(|(want, got)| want.is_none_or(|b| b == *got))
				{
					return Some(start);
				}
			}
			if next >= starts {
				return None;
			}
			block = next;
			next += LANES;
			// an all-wildcard mask, or a block too close to the end for a full
			// read, just sends every lane to the full check
			bits = ends
				.and_then(|((first_at, first), (last_at, last))| {
					let firsts = haystack[first_at + block..].first_chunk()?;
					let lasts = haystack[last_at + block..].first_chunk()?;
					Some(screen(firsts, lasts, first, last))
				})
				.unwrap_or(u32::MAX);
		}
	})
}

/// bit `j` is set when `firsts[j] == first` and `lasts[j] == last`.
///
/// an index loop on purpose: the same thing as a zip/enumerate/fold made the
/// whole search ~40% slower, it doesn't vectorize as well.
fn screen(firsts: &[u8; LANES], lasts: &[u8; LANES], first: u8, last: u8) -> u32 {
	let mut bits = 0;
	for j in 0..LANES {
		bits |= u32::from((firsts[j] == first) & (lasts[j] == last)) << j;
	}
	bits
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn parse_mask_roundtrips_bytes_and_wildcards() {
		assert_eq!(parse_mask("A1 ?? ?? ?? ??"), vec![
			Some(0xA1),
			None,
			None,
			None,
			None
		]);
		assert_eq!(parse_mask("00 ff"), vec![Some(0x00), Some(0xFF)]);
	}

	#[test]
	fn unique_match_finds_single() {
		let hay = [0x00, 0xA1, 0xDE, 0xAD, 0xBE, 0xEF, 0x00];
		let sig = parse_mask("A1 ?? ?? ?? ??");
		assert_eq!(unique_match(&hay, &sig, "t"), Ok(1));
	}

	#[test]
	fn unique_match_rejects_ambiguous() {
		let hay = [0xA1, 0x00, 0xA1, 0x00];
		let sig = parse_mask("A1 00");
		assert_eq!(unique_match(&hay, &sig, "t"), Err(Error::Ambiguous("t")));
	}

	#[test]
	fn unique_match_rejects_missing() {
		let hay = [0x00, 0x01, 0x02];
		let sig = parse_mask("A1 A1");
		assert_eq!(unique_match(&hay, &sig, "t"), Err(Error::NotFound("t")));
	}

	#[test]
	fn find_all_sees_hits_in_full_blocks_and_the_short_tail() {
		// 70 bytes: full blocks at 0 and 32, then a 6-byte tail that can't be
		// screened and goes straight to the full check
		let mut hay = [0u8; 70];
		for at in [0, 31, 66] {
			hay[at] = 0xAA;
			hay[at + 2] = 0xBB;
		}
		let bytes: &'static [u8] = Box::leak(Box::new(hay));
		let module = Module::from_parts(0, 0, bytes);
		let sig = Signature::new(SignatureTreatment::NoOffset, "AA ?? BB ??");
		assert_eq!(sig.find_all(&module, "t"), Ok(vec![0, 31, 66]));
	}

	#[test]
	fn leading_wildcards_cannot_reach_before_the_haystack() {
		let sig = parse_mask("?? ?? AA");
		assert_eq!(
			unique_match(&[0xAA, 0x00, 0x00], &sig, "t"),
			Err(Error::NotFound("t"))
		);
		assert_eq!(unique_match(&[0x00, 0x00, 0xAA], &sig, "t"), Ok(0));
	}

	#[test]
	fn all_wildcard_mask_matches_everywhere() {
		let sig = parse_mask("?? ??");
		assert_eq!(unique_match(&[1, 2], &sig, "t"), Ok(0));
		assert_eq!(
			unique_match(&[1, 2, 3], &sig, "t"),
			Err(Error::Ambiguous("t"))
		);
	}

	#[test]
	fn find_all_returns_every_hit_in_order() {
		let bytes: &'static [u8] = Box::leak(Box::new([0xA1, 0x00, 0x90, 0xA1, 0x00, 0xA1]));
		let module = Module::from_parts(0, 0x400000, bytes);
		let sig = Signature::new(SignatureTreatment::NoOffset, "A1 00");
		assert_eq!(sig.find_all(&module, "t"), Ok(vec![0x400000, 0x400003]));
	}

	#[test]
	fn find_all_with_no_hit_is_empty_not_an_error() {
		let bytes: &'static [u8] = Box::leak(Box::new([0x00, 0x01]));
		let module = Module::from_parts(0, 0x400000, bytes);
		let sig = Signature::new(SignatureTreatment::NoOffset, "A1 00");
		assert_eq!(sig.find_all(&module, "t"), Ok(vec![]));
	}

	#[test]
	fn offset_by_call_follows_rel32_without_dereferencing() {
		// at 0x400010: `call +0x20` -> 0x400015 + 0x20 = 0x400035
		let bytes: &'static [u8] = Box::leak(Box::new([
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0xE8, 0x20, 0x00, 0x00, 0x00, 0x90,
		]));
		let module = Module::from_parts(0, 0x400000, bytes);
		let sig = Signature::new(SignatureTreatment::OffsetByCall, "E8 20 00 00 00 90");
		assert_eq!(sig.find(&module, "t"), Ok(0x400035));
	}

	#[test]
	fn offset_by_call_rejects_a_truncated_rel32() {
		let bytes: &'static [u8] = Box::leak(Box::new([0x00, 0xE8, 0x01, 0x02]));
		let module = Module::from_parts(0, 0x400000, bytes);
		let sig = Signature::new(SignatureTreatment::OffsetByCall, "E8");
		assert_eq!(sig.find(&module, "t"), Err(Error::NotFound("t")));
	}

	#[test]
	fn offset_by_int_reads_the_operand_out_of_the_slice() {
		// `A1 EC B2 42 00` = mov eax, [0x42B2EC]
		let bytes: &'static [u8] = Box::leak(Box::new([0x90, 0xA1, 0xEC, 0xB2, 0x42, 0x00, 0x90]));
		let module = Module::from_parts(0, 0x500000, bytes);
		let sig = Signature::new(SignatureTreatment::OffsetByInt(1), "A1 ?? ?? ?? ?? 90");
		assert_eq!(sig.find(&module, "t"), Ok(0x42B2EC));
	}
}
