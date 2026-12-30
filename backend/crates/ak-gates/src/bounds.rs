//! Arithmetic on sizes, counts and offsets that arrive from outside: a
//! finding count from a scanner, a page number from a query string, a length
//! declared inside an uploaded file. Each function here is total (no input
//! overflows or panics) and its result stays inside the bound its caller
//! relies on.

/// Score penalty per finding, by severity.
pub const CRITICAL_PENALTY: i32 = 25;
pub const HIGH_PENALTY: i32 = 10;
pub const MEDIUM_PENALTY: i32 = 3;
pub const LOW_PENALTY: i32 = 1;

/// A repository's security score from its finding counts: 100 less the
/// weighted penalty, clamped to `0..=100`.
///
/// Computed in `i64`, where four `i32` counts times these weights cannot
/// overflow, so a very large count cannot wrap round to a good score.
pub fn security_score(critical: i32, high: i32, medium: i32, low: i32) -> i32 {
    let penalty = i64::from(critical) * i64::from(CRITICAL_PENALTY)
        + i64::from(high) * i64::from(HIGH_PENALTY)
        + i64::from(medium) * i64::from(MEDIUM_PENALTY)
        + i64::from(low) * i64::from(LOW_PENALTY);
    let score = (100 - penalty).clamp(0, 100);
    // In 0..=100 after the clamp.
    score as i32
}

/// The letter band of a security score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum GradeBand {
    F,
    D,
    C,
    B,
    A,
}

/// The band a score falls in: 90 and above is A, 75 to 89 B, 50 to 74 C,
/// 25 to 49 D, anything lower (negative included) F.
pub fn grade_band(score: i32) -> GradeBand {
    match score {
        90.. => GradeBand::A,
        75..=89 => GradeBand::B,
        50..=74 => GradeBand::C,
        25..=49 => GradeBand::D,
        _ => GradeBand::F,
    }
}

/// The OFFSET of a page: `(page - 1) * per_page`, computed in `i64`. Page 0
/// is read as page 1. The product of two large `u32` values can pass
/// `i64::MAX`, so it saturates there; with a page size capped below 2^31 it
/// is always exact.
pub fn offset_for(page: u32, per_page: u32) -> i64 {
    i64::from(page.saturating_sub(1)).saturating_mul(i64::from(per_page))
}

/// Clamp raw `page` / `per_page` query values for an OFFSET listing whose
/// page size has its own default and bounds: `page >= 1`, and `per_page` is
/// raised to `min_per_page` and then capped at `max_per_page`. Returns
/// `(page, per_page, offset)`.
pub fn page_offset_within(
    page: Option<u32>,
    per_page: Option<u32>,
    default_per_page: u32,
    min_per_page: u32,
    max_per_page: u32,
) -> (u32, u32, i64) {
    let page = page.unwrap_or(1).max(1);
    let per_page = per_page
        .unwrap_or(default_per_page)
        .max(min_per_page)
        .min(max_per_page);
    (page, per_page, offset_for(page, per_page))
}

/// Clamp raw `page` / `per_page` query values for an OFFSET listing:
/// `page >= 1`, `per_page` defaults to 20 and is clamped to `1..=100`.
/// Returns `(page, per_page, offset)`; the offset is computed in `i64` and
/// cannot overflow.
pub fn page_offset(page: Option<u32>, per_page: Option<u32>) -> (u32, u32, i64) {
    page_offset_within(page, per_page, 20, 1, 100)
}

/// The same for handlers whose query type is signed: a zero or negative
/// page is page 1, `per_page` is raised to `min_per_page` and then capped at
/// `max_per_page`, never below 0, and the offset saturates instead of
/// overflowing.
pub fn page_offset_i64(
    page: i64,
    per_page: i64,
    min_per_page: i64,
    max_per_page: i64,
) -> (i64, i64, i64) {
    let page = page.max(1);
    let per_page = per_page.max(min_per_page).min(max_per_page).max(0);
    let offset = (page - 1).saturating_mul(per_page);
    (page, per_page, offset)
}

/// How many more bytes an upload session may take: the cap less what the
/// session already holds. A cap of 0 means no cap (`usize::MAX`); a negative
/// stored size is corrupt and admits nothing.
pub fn upload_session_body_limit(existing_bytes: i64, max_upload_size_bytes: u64) -> usize {
    if max_upload_size_bytes == 0 {
        return usize::MAX;
    }
    let existing_bytes = match u64::try_from(existing_bytes) {
        Ok(value) => value,
        Err(_) => return 0,
    };
    max_upload_size_bytes
        .saturating_sub(existing_bytes)
        .try_into()
        .unwrap_or(usize::MAX)
}

/// The inclusive byte range of the part that starts at `start` in an object
/// of `size` bytes copied in parts of `part_size`, or `None` when `start` is
/// at or past the end. Every part is `part_size` long except a shorter last
/// one. A `part_size` of 0 is treated as 1, so the walk always advances.
pub fn part_range(start: u64, size: u64, part_size: u64) -> Option<(u64, u64)> {
    if start >= size {
        return None;
    }
    let end = start.saturating_add(part_size.max(1)).min(size) - 1;
    Some((start, end))
}

/// Why a declared header length is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderLenError {
    /// The declared length is zero.
    Zero,
    /// The declared length is over the limit.
    OverLimit,
    /// The declared length runs past the end of the file.
    OverFile,
}

/// Check a header length declared in a file's 8-byte prefix against the
/// limit and against the file's own size.
pub fn checked_header_len(
    declared: u64,
    file_size: u64,
    max_header_bytes: u64,
) -> Result<u64, HeaderLenError> {
    if declared == 0 {
        return Err(HeaderLenError::Zero);
    }
    if declared > max_header_bytes {
        return Err(HeaderLenError::OverLimit);
    }
    if declared > file_size.saturating_sub(8) {
        return Err(HeaderLenError::OverFile);
    }
    Ok(declared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_spot_checks() {
        assert_eq!(security_score(0, 0, 0, 0), 100);
        assert_eq!(security_score(1, 0, 0, 0), 75);
        assert_eq!(security_score(0, 1, 1, 1), 86);
        assert_eq!(security_score(4, 0, 0, 0), 0);
        assert_eq!(security_score(i32::MAX, i32::MAX, i32::MAX, i32::MAX), 0);
    }

    #[test]
    fn signed_paging_spot_checks() {
        assert_eq!(page_offset_i64(3, 10, 0, 100), (3, 10, 20));
        assert_eq!(page_offset_i64(3, 0, 0, 100), (3, 0, 0));
        assert_eq!(page_offset_i64(3, 0, 1, 100), (3, 1, 2));
        assert_eq!(page_offset_i64(-1, -1, 0, 100), (1, 0, 0));
        assert_eq!(page_offset_i64(2, 500, 0, 100), (2, 100, 100));
        assert_eq!(
            page_offset_i64(i64::MAX, 2, 1, 100),
            (i64::MAX, 2, i64::MAX)
        );
    }

    #[test]
    fn part_ranges_cover_the_object() {
        let mut ranges = Vec::new();
        let mut start = 0;
        while let Some((s, e)) = part_range(start, 10, 4) {
            ranges.push((s, e));
            start = e + 1;
        }
        assert_eq!(ranges, vec![(0, 3), (4, 7), (8, 9)]);
    }
}

/// Why a ranged read is refused before it is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeError {
    /// A length of zero: an inclusive range cannot be empty.
    Empty,
    /// `offset + length` does not fit in `u64`.
    Overflow,
}

/// The inclusive byte range `(first, last)` of a read of `length` bytes at
/// `offset`, for an HTTP `Range: bytes=first-last` header.
pub fn inclusive_range(offset: u64, length: u64) -> Result<(u64, u64), RangeError> {
    if length == 0 {
        return Err(RangeError::Empty);
    }
    let end_exclusive = offset.checked_add(length).ok_or(RangeError::Overflow)?;
    Ok((offset, end_exclusive - 1))
}

/// The exclusive end of a read of `length` bytes at `offset`, or `None` when
/// it does not fit in `u64`.
pub fn exclusive_end(offset: u64, length: u64) -> Option<u64> {
    offset.checked_add(length)
}

/// The last byte of an upload chunk of `len` bytes starting at `start`, for
/// a `Content-Range` header; `None` for an empty chunk. Saturates instead of
/// overflowing.
pub fn chunk_last_byte(start: u64, len: u64) -> Option<u64> {
    if len == 0 {
        None
    } else {
        Some(start.saturating_add(len - 1))
    }
}

/// How many parts a multipart upload of known size aims for: nine tenths of
/// the part budget, at least 1.
pub fn target_parts(max_parts: u64) -> u64 {
    (max_parts.saturating_mul(9) / 10).max(1)
}

/// How many parts a stream of unknown size uploads at each size before the
/// part size doubles: a tenth of the part budget, at least 1.
pub fn parts_per_tier(max_parts: u64) -> u32 {
    u32::try_from(max_parts / 10).unwrap_or(u32::MAX).max(1)
}

/// The number of doublings after which a streamed part is at its maximum.
pub const MAX_PART_TIER: u32 = 10;

/// The size of part `part_index` (0-based) of a multipart upload, between
/// `min_part` and `max_part`.
///
/// Known size: one size for the whole object, `ceil(size / target_parts)`
/// clamped into the bounds. Unknown size: `min_part`, doubling every
/// `parts_per_tier` parts, capped at `max_part` and held there from tier
/// [`MAX_PART_TIER`] on.
pub fn adaptive_part_size(
    object_size: Option<u64>,
    part_index: u32,
    max_parts: u64,
    min_part: u64,
    max_part: u64,
) -> u64 {
    match object_size {
        Some(size) => size
            .div_ceil(target_parts(max_parts))
            .max(min_part)
            .min(max_part),
        None => {
            let tier = part_index / parts_per_tier(max_parts);
            if tier >= MAX_PART_TIER {
                max_part
            } else {
                min_part.saturating_mul(1 << tier).min(max_part)
            }
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// The score is always in `0..=100`, for every four `i32` counts, and
    /// the computation never overflows (Kani checks every arithmetic step).
    #[kani::proof]
    #[kani::unwind(1)]
    fn the_score_stays_in_range() {
        let (c, h, m, l): (i32, i32, i32, i32) = kani::any();
        let score = security_score(c, h, m, l);
        assert!((0..=100).contains(&score));
        kani::cover!(c == i32::MAX && h == i32::MAX, "the largest counts");
        kani::cover!(score == 100 && c == 0);
        kani::cover!(score == 0);
    }

    /// A good score means few findings: with any critical finding the score
    /// is at most 75, with four it is 0, and a score of 90 or more means no
    /// critical finding and at most one high. No count is large enough to
    /// wrap round to a good score.
    #[kani::proof]
    #[kani::unwind(1)]
    fn findings_always_cost() {
        let (c, h, m, l): (i32, i32, i32, i32) = kani::any();
        // Counts of findings are not negative.
        kani::assume(c >= 0 && h >= 0 && m >= 0 && l >= 0);
        let score = security_score(c, h, m, l);
        if c >= 1 {
            assert!(score <= 75);
        }
        if c >= 4 || h >= 10 {
            assert_eq!(score, 0);
        }
        if score >= 90 {
            assert!(c == 0 && h <= 1 && m <= 3 && l <= 10);
        }
        if c == 0 && h == 0 && m == 0 && l == 0 {
            assert_eq!(score, 100);
        }
        kani::cover!(
            c == i32::MAX,
            "more critical findings than fit a wrapping sum"
        );
        kani::cover!(score >= 90 && h == 1);
    }

    /// One more finding of any severity never raises the score.
    #[kani::proof]
    #[kani::unwind(1)]
    fn another_finding_never_raises_the_score() {
        let (c, h, m, l): (i32, i32, i32, i32) = kani::any();
        // Counts of findings are not negative.
        kani::assume(c >= 0 && h >= 0 && m >= 0 && l >= 0);
        // Room to add one finding to each count.
        kani::assume(c < i32::MAX && h < i32::MAX && m < i32::MAX && l < i32::MAX);
        let before = security_score(c, h, m, l);
        assert!(security_score(c + 1, h, m, l) <= before);
        assert!(security_score(c, h + 1, m, l) <= before);
        assert!(security_score(c, h, m + 1, l) <= before);
        assert!(security_score(c, h, m, l + 1) <= before);
        kani::cover!(before == 100);
        kani::cover!(before > 0 && security_score(c, h, m, l + 1) < before);
    }

    /// The band never falls as the score rises, every band is reachable, and
    /// the edges are where the documentation puts them.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_higher_score_never_grades_lower() {
        let a: i32 = kani::any();
        let b: i32 = kani::any();
        if a <= b {
            assert!(grade_band(a) <= grade_band(b));
        }
        assert_eq!(grade_band(a) == GradeBand::A, a >= 90);
        assert_eq!(grade_band(a) == GradeBand::F, a < 25);
        kani::cover!(grade_band(a) == GradeBand::B);
        kani::cover!(grade_band(a) == GradeBand::C);
        kani::cover!(grade_band(a) == GradeBand::D);
        kani::cover!(a < 0);
    }

    /// Score and band together: a repository with a critical finding is never
    /// better than B, an A means no critical and at most one high finding,
    /// and four critical findings are an F.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_critical_finding_never_grades_a() {
        let c: i32 = kani::any();
        let h: i32 = kani::any();
        let m: i32 = kani::any();
        let l: i32 = kani::any();
        // Counts of findings: a count is never negative.
        kani::assume(c >= 0 && h >= 0 && m >= 0 && l >= 0);
        let band = grade_band(security_score(c, h, m, l));
        if c >= 1 {
            assert!(band <= GradeBand::B);
        }
        if band == GradeBand::A {
            assert!(c == 0 && h <= 1);
        }
        if c >= 4 {
            assert_eq!(band, GradeBand::F);
        }
        kani::cover!(band == GradeBand::A && h == 1);
        kani::cover!(c == 1 && band == GradeBand::B);
        kani::cover!(band == GradeBand::F && c == 0);
    }

    /// A ranged read: refused when empty or past `u64`, otherwise the range
    /// starts at the offset, covers exactly `length` bytes and does not wrap.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_read_range_covers_exactly_its_length() {
        let offset: u64 = kani::any();
        let length: u64 = kani::any();
        match inclusive_range(offset, length) {
            Ok((first, last)) => {
                assert_eq!(first, offset);
                assert!(last >= first);
                assert_eq!(last as u128 - first as u128 + 1, length as u128);
                assert_eq!(exclusive_end(offset, length), Some(last + 1));
            }
            Err(RangeError::Empty) => assert_eq!(length, 0),
            Err(RangeError::Overflow) => {
                assert!(offset as u128 + length as u128 > u64::MAX as u128);
                assert_eq!(exclusive_end(offset, length), None);
            }
        }
        kani::cover!(inclusive_range(offset, length) == Ok((0, u64::MAX - 1)));
        kani::cover!(inclusive_range(offset, length) == Err(RangeError::Overflow));
        kani::cover!(length == 1 && offset == u64::MAX - 1);
    }

    /// An upload chunk: no last byte when empty, otherwise at or after its
    /// first byte, exact whenever it fits.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_chunk_never_ends_before_it_starts() {
        let start: u64 = kani::any();
        let len: u64 = kani::any();
        match chunk_last_byte(start, len) {
            None => assert_eq!(len, 0),
            Some(last) => {
                assert!(last >= start);
                let exact = start as u128 + len as u128 - 1;
                assert_eq!(last as u128, exact.min(u64::MAX as u128));
            }
        }
        kani::cover!(len == 0);
        kani::cover!(start as u128 + len as u128 > u64::MAX as u128, "saturates");
    }

    /// The part size stays inside its bounds for every object size, part
    /// index and part budget, with no division by zero and no overflow; a
    /// streamed part never shrinks as the index climbs, and is at its
    /// maximum from the tenth tier on.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_part_size_stays_within_its_bounds() {
        let object_size: Option<u64> = kani::any();
        let part_index: u32 = kani::any();
        let max_parts: u64 = kani::any();
        let min_part: u64 = kani::any();
        let max_part: u64 = kani::any();
        // The bounds are constants with the minimum below the maximum.
        kani::assume(1 <= min_part && min_part <= max_part);
        let size = adaptive_part_size(object_size, part_index, max_parts, min_part, max_part);
        assert!(min_part <= size && size <= max_part);
        assert!(target_parts(max_parts) >= 1);
        assert!(parts_per_tier(max_parts) >= 1);
        if object_size.is_none() {
            let later: u32 = kani::any();
            if later >= part_index {
                let after = adaptive_part_size(None, later, max_parts, min_part, max_part);
                assert!(after >= size);
            }
            if part_index / parts_per_tier(max_parts) >= MAX_PART_TIER {
                assert_eq!(size, max_part);
            }
            if part_index < parts_per_tier(max_parts) {
                assert_eq!(size, min_part);
            }
        }
        kani::cover!(object_size.is_some() && min_part < size && size < max_part);
        kani::cover!(object_size.is_none() && min_part < size && size < max_part);
        kani::cover!(max_parts == 0);
        kani::cover!(max_parts == u64::MAX);
    }

    /// The part count aimed for never passes the budget, and an object of known
    /// size fits it: unless the part size is at its maximum, `max_parts` parts
    /// cover the object. The second half is bounded at sizes below 2^20 and
    /// budgets below 1024; the first holds for every budget.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_known_size_fits_the_part_budget() {
        let budget: u64 = kani::any();
        if budget >= 1 {
            assert!(target_parts(budget) <= budget);
        }
        let object_size: u64 = kani::any();
        let max_parts: u64 = kani::any();
        let min_part: u64 = kani::any();
        let max_part: u64 = kani::any();
        // The bounds are constants with the minimum below the maximum.
        kani::assume(1 <= min_part && min_part <= max_part);
        // The bound of this harness; see its comment.
        kani::assume(object_size < 1 << 20 && max_parts < 1024);
        // A budget of one part leaves no margin to aim below.
        kani::assume(max_parts >= 2);
        let size = adaptive_part_size(Some(object_size), 0, max_parts, min_part, max_part);
        if size < max_part {
            assert!(size as u128 * max_parts as u128 >= object_size as u128);
        }
        kani::cover!(min_part < size && size < max_part);
        kani::cover!(size == max_part && min_part < max_part);
        kani::cover!(budget == u64::MAX);
    }

    /// Paging: the page is at least 1, the page size is `1..=100`, and the
    /// offset is exactly `(page - 1) * per_page`, never negative, for every
    /// query value.
    #[kani::proof]
    #[kani::unwind(1)]
    fn the_offset_is_never_negative() {
        let page: Option<u32> = kani::any();
        let per_page: Option<u32> = kani::any();
        let (p, pp, offset) = page_offset(page, per_page);
        assert!(p >= 1);
        assert!((1..=100).contains(&pp));
        assert!(offset >= 0);
        assert_eq!(offset as i128, (p as i128 - 1) * pp as i128);
        if page == Some(0) || page.is_none() {
            assert_eq!(offset, 0);
        }
        kani::cover!(page == Some(u32::MAX) && per_page == Some(u32::MAX));
        kani::cover!(page == Some(0) && per_page == Some(0));
        kani::cover!(per_page.is_none() && pp == 20);
    }

    /// With any default and bounds: the page is at least 1, the page size
    /// never passes the cap, is at least the floor when the floor is within
    /// the cap, and the offset is exactly `(page - 1) * per_page` for any cap
    /// below 2^31 (saturating at `i64::MAX` above that).
    #[kani::proof]
    #[kani::unwind(1)]
    fn the_bounded_offset_is_exact() {
        let page: Option<u32> = kani::any();
        let per_page: Option<u32> = kani::any();
        let default: u32 = kani::any();
        let min: u32 = kani::any();
        let max: u32 = kani::any();
        let (p, pp, offset) = page_offset_within(page, per_page, default, min, max);
        assert!(p >= 1);
        assert!(pp <= max);
        if min <= max {
            assert!(pp >= min);
        }
        if let Some(asked) = per_page {
            if min <= asked && asked <= max {
                assert_eq!(pp, asked);
            }
        }
        assert!(offset >= 0);
        let exact = (p as i128 - 1) * pp as i128;
        if max <= i32::MAX as u32 {
            assert_eq!(offset as i128, exact);
        } else {
            assert_eq!(offset as i128, exact.min(i64::MAX as i128));
        }
        kani::cover!(page == Some(u32::MAX) && pp == u32::MAX, "saturates");
        kani::cover!(min > max);
        kani::cover!(
            per_page == Some(0) && pp == 0,
            "a floor of 0 keeps an empty page"
        );
    }

    /// The bare offset: never negative, 0 for pages 0 and 1, and otherwise
    /// `(page - 1) * per_page`, saturating at `i64::MAX`.
    #[kani::proof]
    #[kani::unwind(1)]
    fn the_offset_of_a_page_is_exact() {
        let page: u32 = kani::any();
        let per_page: u32 = kani::any();
        let offset = offset_for(page, per_page);
        assert!(offset >= 0);
        if page <= 1 {
            assert_eq!(offset, 0);
        } else {
            let exact = (page as i128 - 1) * per_page as i128;
            assert_eq!(offset as i128, exact.min(i64::MAX as i128));
        }
        kani::cover!(page == u32::MAX && per_page == u32::MAX, "saturates");
        kani::cover!(page > 1 && per_page > 0 && offset < i64::MAX);
        kani::cover!(page == 0);
    }

    /// The signed variant: every `i64` page and page size gives a page of at
    /// least 1, a page size within the floor and the cap (as asked when it is
    /// already there) and an offset that is not negative, with no overflow.
    #[kani::proof]
    #[kani::unwind(1)]
    fn the_signed_offset_is_never_negative() {
        let page: i64 = kani::any();
        let per_page: i64 = kani::any();
        let min_per_page: i64 = kani::any();
        let max_per_page: i64 = kani::any();
        let (p, pp, offset) = page_offset_i64(page, per_page, min_per_page, max_per_page);
        assert!(p >= 1);
        assert!(pp >= 0);
        if max_per_page >= 0 {
            assert!(pp <= max_per_page);
            if min_per_page <= max_per_page {
                assert!(pp >= min_per_page);
            }
        }
        if per_page >= 0 && min_per_page <= per_page && per_page <= max_per_page {
            assert_eq!(pp, per_page);
        }
        assert!(offset >= 0);
        if page <= 1 || pp == 0 {
            assert_eq!(offset, 0);
        }
        kani::cover!(page == i64::MIN && per_page == i64::MIN);
        kani::cover!(page == i64::MAX && per_page == i64::MAX, "saturates");
        kani::cover!(max_per_page <= 0);
        kani::cover!(
            per_page == 0 && min_per_page == 0 && max_per_page > 0,
            "a floor of 0 keeps an empty page"
        );
        kani::cover!(per_page == 0 && pp == 1, "a floor of 1 lifts it");
    }

    /// An upload session never takes more than its cap: what it already
    /// holds plus what it may still take is at most the cap. No cap means no
    /// limit, and a negative stored size admits nothing.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_session_never_passes_its_cap() {
        let existing: i64 = kani::any();
        let cap: u64 = kani::any();
        let limit = upload_session_body_limit(existing, cap);
        if cap == 0 {
            assert_eq!(limit, usize::MAX);
        } else if existing < 0 {
            assert_eq!(limit, 0);
        } else {
            let total = existing as u128 + limit as u128;
            // Already over the cap admits nothing; otherwise the total is
            // at most the cap.
            if existing as u64 >= cap {
                assert_eq!(limit, 0);
            } else {
                assert!(total <= cap as u128);
                assert_eq!(total, cap as u128);
            }
        }
        kani::cover!(cap != 0 && existing > 0 && limit > 0);
        kani::cover!(cap != 0 && existing as u64 > cap && existing > 0);
        kani::cover!(existing == i64::MIN);
    }

    /// One step of the part walk: a part starts where asked, ends inside the
    /// object, is at most `part_size` long (at least one byte), and is
    /// shorter than `part_size` only when it is the last. No overflow for
    /// any `u64` inputs.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_part_stays_inside_the_object() {
        let start: u64 = kani::any();
        let size: u64 = kani::any();
        let part_size: u64 = kani::any();
        match part_range(start, size, part_size) {
            None => assert!(start >= size),
            Some((s, e)) => {
                assert!(start < size);
                assert_eq!(s, start);
                assert!(s <= e && e < size);
                let len = e - s + 1;
                assert!(len <= part_size.max(1));
                if len < part_size {
                    assert_eq!(e, size - 1);
                }
            }
        }
        kani::cover!(part_size == 0 && start < size);
        kani::cover!(start < size && size == u64::MAX && part_size == u64::MAX);
        kani::cover!(start >= size);
    }

    /// The whole walk, for small objects: the parts are contiguous, start at
    /// 0, end at the last byte, and there are exactly `ceil(size /
    /// part_size)` of them. Bounded at six bytes; the step proof above is
    /// what holds at every size.
    #[kani::proof]
    #[kani::unwind(8)]
    fn the_parts_tile_the_object() {
        let size: u64 = kani::any();
        let part_size: u64 = kani::any();
        // The bound of this harness; see its comment.
        kani::assume(size <= 6 && part_size >= 1 && part_size <= 6);
        let mut next = 0u64;
        let mut parts = 0u64;
        while let Some((s, e)) = part_range(next, size, part_size) {
            assert_eq!(s, next);
            next = e + 1;
            parts += 1;
        }
        assert_eq!(next, size);
        assert_eq!(parts, size.div_ceil(part_size));
        kani::cover!(parts == 6);
        kani::cover!(parts == 1 && size == 6);
        kani::cover!(size == 0);
    }

    /// A declared header length is accepted only when it is non-zero, within
    /// the limit, and the header fits in the file after its 8-byte prefix.
    /// Both directions, with no overflow for any `u64` inputs.
    #[kani::proof]
    #[kani::unwind(1)]
    fn an_accepted_header_fits_the_file() {
        let declared: u64 = kani::any();
        let file_size: u64 = kani::any();
        let max: u64 = kani::any();
        let fits = declared != 0 && declared <= max && (declared as u128 + 8) <= file_size as u128;
        match checked_header_len(declared, file_size, max) {
            Ok(len) => {
                assert!(fits);
                assert_eq!(len, declared);
            }
            Err(_) => assert!(!fits),
        }
        kani::cover!(fits && declared == max);
        kani::cover!(declared == u64::MAX && file_size == u64::MAX);
        kani::cover!(file_size < 8);
    }

    /// Each refusal names its reason, in a fixed order: zero, then the
    /// limit, then the file.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_refused_header_names_its_reason() {
        let declared: u64 = kani::any();
        let file_size: u64 = kani::any();
        let max: u64 = kani::any();
        let got = checked_header_len(declared, file_size, max);
        if declared == 0 {
            assert_eq!(got, Err(HeaderLenError::Zero));
        } else if declared > max {
            assert_eq!(got, Err(HeaderLenError::OverLimit));
        } else if got.is_err() {
            assert_eq!(got, Err(HeaderLenError::OverFile));
        }
        kani::cover!(got == Err(HeaderLenError::OverFile));
        kani::cover!(got == Err(HeaderLenError::OverLimit) && file_size == 0);
    }
}
