//! A credential's repository restriction, as a list of ids.
//!
//! `None` is "no restriction"; `Some(ids)` allows exactly `ids`, so
//! `Some(&[])` allows nothing. The backend's `AccessScope` (`Admin` /
//! `Restricted`) is this, over `Uuid`.

/// Whether a restriction allows `id`: no restriction allows everything, a
/// list allows only its members, an empty list nothing.
pub fn scope_grants<T: PartialEq>(allowed: Option<&[T]>, id: &T) -> bool {
    match allowed {
        None => true,
        Some(ids) => ids.contains(id),
    }
}

/// What a caller may see, narrowed by its token's restriction (#1803): an id
/// is in the result exactly when both allow it. An unrestricted token leaves
/// `visible` unchanged; an unrestricted `visible` becomes the token's list;
/// an empty token list gives an empty result, never "no restriction".
pub fn intersect_scope<T: PartialEq + Clone>(
    visible: Option<Vec<T>>,
    token: Option<&[T]>,
) -> Option<Vec<T>> {
    match token {
        None => visible,
        Some(scope) => match visible {
            None => Some(scope.to_vec()),
            Some(ids) => Some(ids.into_iter().filter(|id| scope.contains(id)).collect()),
        },
    }
}

/// What a newly minted token inherits from the credential that mints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MintCeiling {
    /// The credential is unrestricted: the request's own restriction, if
    /// any, applies unchanged.
    Unrestricted,
    /// The new token is stamped with the credential's repositories.
    Inherit,
    /// A restricted credential may not name a restriction of its own.
    RefusedNamesRestriction,
    /// The credential's restriction matches no repository; an empty
    /// restriction would be stored as none, so it cannot mint.
    RefusedEmpty,
}

impl MintCeiling {
    pub fn is_refused(self) -> bool {
        matches!(
            self,
            MintCeiling::RefusedNamesRestriction | MintCeiling::RefusedEmpty
        )
    }
}

/// The ceiling for a mint (GHSA-qh2h-m7hp-27pc): `credential_restriction` is
/// `None` for an unrestricted credential, otherwise how many repositories
/// its restriction resolves to.
pub fn mint_ceiling(
    credential_restriction: Option<usize>,
    requests_restriction: bool,
) -> MintCeiling {
    match credential_restriction {
        None => MintCeiling::Unrestricted,
        Some(_) if requests_restriction => MintCeiling::RefusedNamesRestriction,
        Some(0) => MintCeiling::RefusedEmpty,
        Some(_) => MintCeiling::Inherit,
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// The bound of the list proofs: restrictions of up to this many ids.
    const MAX_IDS: usize = 2;

    fn any_list() -> ([u8; MAX_IDS], usize) {
        let ids: [u8; MAX_IDS] = kani::any();
        let len: usize = kani::any();
        // The bound of these harnesses: a list of at most MAX_IDS ids.
        kani::assume(len <= MAX_IDS);
        (ids, len)
    }

    /// An empty restriction grants nothing, no restriction grants
    /// everything, and a list grants exactly its members.
    #[kani::proof]
    #[kani::unwind(4)]
    fn an_empty_restriction_grants_nothing() {
        let (ids, len) = any_list();
        let id: u8 = kani::any();
        let list = &ids[..len];
        assert!(scope_grants::<u8>(None, &id));
        assert!(!scope_grants(Some(&[]), &id));
        let mut member = false;
        for candidate in list {
            if *candidate == id {
                member = true;
            }
        }
        assert_eq!(scope_grants(Some(list), &id), member);
        kani::cover!(len == MAX_IDS && member);
        kani::cover!(len == MAX_IDS && !member);
    }

    /// The intersection grants an id exactly when both sides do, so a token
    /// never widens what its owner sees and never sees outside its own list;
    /// a restricted token never yields "no restriction".
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_token_never_widens_what_is_visible() {
        let (visible_ids, visible_len) = any_list();
        let (token_ids, token_len) = any_list();
        let visible_restricted: bool = kani::any();
        let token_restricted: bool = kani::any();
        let id: u8 = kani::any();

        let visible = visible_restricted.then(|| visible_ids[..visible_len].to_vec());
        let token = token_restricted.then_some(&token_ids[..token_len]);

        let before = scope_grants(visible.as_deref(), &id);
        let by_token = scope_grants(token, &id);
        let result = intersect_scope(visible, token);

        assert_eq!(scope_grants(result.as_deref(), &id), before && by_token);
        if token_restricted {
            assert!(result.is_some());
        }
        kani::cover!(token_restricted && visible_restricted && before && by_token);
        kani::cover!(token_restricted && token_len == 0 && before);
        kani::cover!(!token_restricted && result.is_none());
    }

    /// Minting: an unrestricted credential has no ceiling; a restricted one
    /// either passes its restriction on or is refused, and is never treated
    /// as unrestricted.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_restricted_credential_never_mints_unrestricted() {
        let restriction: Option<usize> = kani::any();
        let requests_restriction: bool = kani::any();
        let ceiling = mint_ceiling(restriction, requests_restriction);
        assert_eq!(ceiling == MintCeiling::Unrestricted, restriction.is_none());
        if let Some(count) = restriction {
            assert_eq!(
                ceiling == MintCeiling::Inherit,
                !requests_restriction && count > 0
            );
            assert_eq!(ceiling.is_refused(), requests_restriction || count == 0);
        }
        kani::cover!(ceiling == MintCeiling::Inherit);
        kani::cover!(ceiling == MintCeiling::RefusedEmpty);
        kani::cover!(ceiling == MintCeiling::RefusedNamesRestriction && restriction == Some(0));
    }
}
