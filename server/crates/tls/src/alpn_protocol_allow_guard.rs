//! Opt-in ALPN admission for a trusted listener role. Check the server list
//! before sharing the config, select from the complete ClientHello, then verify
//! the completed handshake against that selection before application I/O.

#![forbid(unsafe_code)]

// RFC 7301 uses a one-byte protocol length. Each listener allows at most
// two distinct protocols, so even a streaming offer needs no allocation.
const MAX_TOKEN_BYTES: usize = u8::MAX as usize;
const MAX_PROTOCOLS: usize = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListenerRole {
    Https,
    Imap,
    Smtp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Requirement {
    Required,
    /// Only a missing extension may use the listener's legacy protocol.
    Optional,
}

/// Fixed diagnostics never retain peer input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidServerList,
    MissingAlpn,
    EmptyList,
    TooManyProtocols,
    InvalidToken,
    ProtocolRejected,
    DuplicateProtocol,
    NegotiationMismatch,
}

/// Bound to a single ClientHello. Only server-owned protocol bytes escape.
#[derive(Clone, Copy, Eq, PartialEq)]
#[must_use]
pub struct Selection {
    expected: Option<&'static [u8]>,
}

impl std::fmt::Debug for Selection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Selection").finish_non_exhaustive()
    }
}

impl ListenerRole {
    /// Exact server preference order, independent of client ordering.
    pub fn protocols(self) -> &'static [&'static [u8]] {
        match self {
            Self::Https => &[b"h2", b"http/1.1"],
            Self::Imap => &[b"imap"],
            Self::Smtp => &[b"smtp"],
        }
    }

    /// Check rustls ServerConfig::alpn_protocols, including preference order.
    pub fn check_server_protocols(self, configured: &[Vec<u8>]) -> Result<(), Error> {
        if configured != self.protocols() {
            return Err(Error::InvalidServerList);
        }
        Ok(())
    }

    /// Pass rustls ClientHello::alpn() directly. As in the HTTPS SNI guard,
    /// any foreign or malformed token invalidates the entire offer.
    pub fn select<'a>(
        self,
        requirement: Requirement,
        offered: Option<impl IntoIterator<Item = &'a [u8]>>,
    ) -> Result<Selection, Error> {
        let Some(offered) = offered else {
            return match requirement {
                Requirement::Required => Err(Error::MissingAlpn),
                Requirement::Optional => Ok(Selection { expected: None }),
            };
        };

        let allowed = self.protocols();
        let mut seen = [false; MAX_PROTOCOLS];
        for (index, token) in offered.into_iter().enumerate() {
            if index >= allowed.len() {
                return Err(Error::TooManyProtocols);
            }
            if !(1..=MAX_TOKEN_BYTES).contains(&token.len())
                || !token.iter().all(u8::is_ascii_graphic)
            {
                return Err(Error::InvalidToken);
            }
            let slot = allowed
                .iter()
                .position(|&protocol| protocol == token)
                .ok_or(Error::ProtocolRejected)?;
            let present = seen.get_mut(slot).ok_or(Error::InvalidServerList)?;
            if *present {
                return Err(Error::DuplicateProtocol);
            }
            *present = true;
        }
        let expected = allowed
            .iter()
            .zip(seen)
            .find_map(|(&protocol, present)| present.then_some(protocol))
            .ok_or(Error::EmptyList)?;
        Ok(Selection {
            expected: Some(expected),
        })
    }
}

impl Selection {
    /// Server-preferred protocol, or absence explicitly permitted by policy.
    pub fn protocol(self) -> Option<&'static [u8]> {
        self.expected
    }

    /// Compare the completed connection's alpn_protocol() with this offer's
    /// exact result. Even another allowed protocol would be a mismatch.
    pub fn check_negotiated(self, negotiated: Option<&[u8]>) -> Result<(), Error> {
        if negotiated != self.expected {
            return Err(Error::NegotiationMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ListenerRole::*, Requirement::*};

    const H2: &[u8] = b"h2";
    const HTTP1: &[u8] = b"http/1.1";
    const IMAP: &[u8] = b"imap";
    const IMAPS: &[u8] = b"imaps";
    const SMTP: &[u8] = b"smtp";

    #[test]
    fn server_lists_are_nonempty_exact_and_ordered() {
        for (role, expected) in [
            (Https, vec![H2.to_vec(), HTTP1.to_vec()]),
            (Imap, vec![IMAP.to_vec()]),
            (Smtp, vec![SMTP.to_vec()]),
        ] {
            assert_eq!(role.check_server_protocols(&expected), Ok(()));
            assert_eq!(
                role.check_server_protocols(&[]),
                Err(Error::InvalidServerList)
            );
        }
        for invalid in [
            vec![HTTP1.to_vec(), H2.to_vec()],
            vec![H2.to_vec(), H2.to_vec()],
            vec![H2.to_vec(), SMTP.to_vec()],
            vec![H2.to_vec(), vec![]],
            vec![H2.to_vec(), HTTP1.to_vec(), IMAP.to_vec()],
        ] {
            assert_eq!(
                Https.check_server_protocols(&invalid),
                Err(Error::InvalidServerList)
            );
        }
    }

    #[test]
    fn only_absence_can_use_optional_mode() {
        for role in [Https, Imap, Smtp] {
            let absent = None::<[&[u8]; 0]>;
            assert_eq!(role.select(Required, absent), Err(Error::MissingAlpn));
            let legacy = role.select(Optional, absent).unwrap();
            assert_eq!(legacy.protocol(), None);
            assert_eq!(legacy.check_negotiated(None), Ok(()));
            assert_eq!(
                legacy.check_negotiated(Some(role.protocols()[0])),
                Err(Error::NegotiationMismatch)
            );
            for mode in [Required, Optional] {
                assert_eq!(role.select(mode, Some([])), Err(Error::EmptyList));
                assert_eq!(
                    role.select(mode, Some([b"".as_slice()])),
                    Err(Error::InvalidToken)
                );
            }
        }
    }

    #[test]
    fn roles_reject_foreign_tokens_even_among_valid_offers() {
        for (owner, token) in [
            (Https, H2),
            (Https, HTTP1),
            (Imap, IMAP),
            (Smtp, SMTP),
        ] {
            for role in [Https, Imap, Smtp] {
                for mode in [Required, Optional] {
                    let selected = role.select(mode, Some([token]));
                    if role == owner {
                        assert_eq!(selected.unwrap().protocol(), Some(token));
                    } else {
                        assert_eq!(selected, Err(Error::ProtocolRejected));
                        let valid = role.protocols()[0];
                        assert!(role.select(mode, Some([valid, token])).is_err());
                        assert!(role.select(mode, Some([token, valid])).is_err());
                    }
                }
            }
        }
    }

    #[test]
    fn server_preference_and_handshake_result_are_bound_to_the_offer() {
        let (role, first, second) = (Https, H2, HTTP1);
        for mode in [Required, Optional] {
            for offer in [[first, second], [second, first]] {
                let selection = role.select(mode, Some(offer.into_iter())).unwrap();
                assert_eq!(selection.protocol(), Some(first));
                assert_eq!(selection.check_negotiated(Some(first)), Ok(()));
                for mismatch in [None, Some(second), Some(SMTP), Some(b"".as_slice())] {
                    assert_eq!(
                        selection.check_negotiated(mismatch),
                        Err(Error::NegotiationMismatch)
                    );
                }
            }
            let single = role.select(mode, Some([second])).unwrap();
            assert_eq!(single.check_negotiated(Some(second)), Ok(()));
            assert_eq!(
                single.check_negotiated(Some(first)),
                Err(Error::NegotiationMismatch)
            );
        }
    }

    #[test]
    fn duplicates_and_overlong_iterators_fail_without_collecting() {
        let (role, first, second) = (Https, H2, HTTP1);
        for token in [first, second] {
            assert_eq!(
                role.select(Required, Some([token, token])),
                Err(Error::DuplicateProtocol)
            );
        }
        let mut offers = [first, second, first, second].into_iter();
        assert_eq!(
            role.select(Optional, Some(&mut offers)),
            Err(Error::TooManyProtocols)
        );
        assert_eq!(offers.len(), 1);
        assert_eq!(
            Imap.select(Optional, Some([IMAPS])),
            Err(Error::ProtocolRejected)
        );
        assert_eq!(
            Imap.check_server_protocols(&[IMAP.to_vec(), IMAPS.to_vec()]),
            Err(Error::InvalidServerList)
        );
        assert!(Imap.select(Optional, Some([IMAP, IMAPS])).is_err());
        assert!(Imap.select(Optional, Some([IMAP, IMAP])).is_err());
        assert!(Smtp.select(Optional, Some([SMTP, SMTP])).is_err());
    }

    #[test]
    fn diagnostics_omit_protocol_bytes_and_peer_data() {
        let selection = Https.select(Required, Some([H2])).unwrap();
        assert_eq!(format!("{selection:?}"), "Selection { .. }");
        let peer = b"private.example.test".as_slice();
        let rejected = Https.select(Optional, Some([H2, peer])).unwrap_err();
        assert_eq!(format!("{rejected:?}"), "ProtocolRejected");
        let mismatch = selection.check_negotiated(Some(peer)).unwrap_err();
        assert_eq!(format!("{mismatch:?}"), "NegotiationMismatch");
    }

    #[test]
    fn exact_bytes_only_and_no_invalid_tail_after_a_match() {
        for byte in 0..=u8::MAX {
            let token = [b'h', b'2', byte];
            let error = if byte.is_ascii_graphic() {
                Error::ProtocolRejected
            } else {
                Error::InvalidToken
            };
            assert_eq!(Https.select(Required, Some([H2, &token])), Err(error));
        }
        for invalid in [
            b"H2".as_slice(),
            b"h2c",
            b"http/1",
            b"HTTP/1.1",
            b"h3",
            &[b'a'; 255],
        ] {
            assert_eq!(
                Https.select(Optional, Some([H2, invalid])),
                Err(Error::ProtocolRejected)
            );
        }
        assert_eq!(
            Https.select(Required, Some([H2, &[b'a'; 256]])),
            Err(Error::InvalidToken)
        );
    }
}
