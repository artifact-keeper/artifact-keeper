//! Kani proofs that the Maven version sort does not depend on input order.
//!
//! Run with `cargo kani` in this directory. These are about the Rust that
//! ships: the module below is the backend's own source file.
//!
//! The comparison is a table of arbitrary answers, so it covers orders with
//! cycles and ties as well as Maven 3.9's own. What the proofs do not cover: lists
//! longer than the bound (`formal/rattle` proves any length, on a model), and
//! the parsing of version strings.

#[path = "../../../../backend/src/formats/maven_version.rs"]
mod maven_version;

#[cfg(kani)]
mod proofs {
    use super::maven_version::{insertion_sort_by, sort_from_text_order};
    use std::cmp::Ordering;

    /// Any answer for every pair, consistent or not.
    fn any_comparison<const N: usize>() -> [[Ordering; N]; N] {
        let mut table = [[Ordering::Equal; N]; N];
        for row in table.iter_mut() {
            for answer in row.iter_mut() {
                *answer = match kani::any::<Option<bool>>() {
                    None => Ordering::Equal,
                    Some(true) => Ordering::Less,
                    Some(false) => Ordering::Greater,
                };
            }
        }
        table
    }

    /// `0..N` in any order.
    fn any_order<const N: usize>() -> [u8; N] {
        let mut items: [u8; N] = std::array::from_fn(|i| i as u8);
        for i in (1..N).rev() {
            let j: usize = kani::any();
            // Fisher-Yates: every permutation is reached by some choice of
            // `j <= i`, so nothing is left out.
            kani::assume(j <= i);
            items.swap(i, j);
        }
        items
    }

    fn sorts_alike<const N: usize>(sort: impl Fn(&[u8; N], &[[Ordering; N]; N]) -> Vec<u8>) {
        let table = any_comparison::<N>();
        let first: [u8; N] = std::array::from_fn(|i| i as u8);
        let second = any_order::<N>();
        kani::cover!(first != second, "the inputs differ in order");
        kani::cover!(
            table[0][1] == Ordering::Less
                && table[1][2] == Ordering::Less
                && table[2][0] == Ordering::Less,
            "the comparison has a cycle"
        );
        assert_eq!(sort(&first, &table), sort(&second, &table));
    }

    fn by<const N: usize>(table: &[[Ordering; N]; N]) -> impl Fn(&u8, &u8) -> Ordering + '_ {
        |a, b| table[usize::from(*a)][usize::from(*b)]
    }

    /// The same four versions in any order give the same list, whatever the
    /// comparison says.
    #[kani::proof]
    #[kani::unwind(6)]
    fn four_versions_in_any_order_sort_alike() {
        sorts_alike::<4>(|items, table| sort_from_text_order(items.to_vec(), |v| *v, by(table)));
    }

    /// The text sort is what makes that true: without it three versions are
    /// enough to get two answers. Kani requires this one to fail.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::should_panic]
    fn without_the_text_sort_the_order_matters() {
        sorts_alike::<3>(|items, table| insertion_sort_by(items.to_vec(), |v| *v, by(table)));
    }
}
