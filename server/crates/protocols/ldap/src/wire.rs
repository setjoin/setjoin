//! Bound the declared size before passing an LDAP message to the codec.
use bytes::BytesMut;
use ldap3_proto::{proto::LdapMsg, LdapCodec};
use std::io;
use tokio_util::codec::{Decoder, Encoder};
pub struct Codec(pub LdapCodec);
impl Decoder for Codec {
    type Item = LdapMsg;
    type Error = io::Error;
    fn decode(&mut self, b: &mut BytesMut) -> io::Result<Option<LdapMsg>> {
        // The upstream codec's buffer cap alone waits
        // for payload bytes, so check the small BER frame header first.
        if let Some(&tag) = b.first() {
            if tag != 0x30 {
                return Err(io::Error::other("LDAP frame must be a sequence"));
            }
        }
        if b.len() >= 2 {
            let lead = b[1];
            let count = if lead & 0x80 == 0 {
                0
            } else {
                usize::from(lead & 0x7f)
            };
            if lead & 0x80 != 0 && (count == 0 || count > 4) {
                return Err(io::Error::other("unsupported LDAP length"));
            }
            if b.len() >= 2 + count {
                let length = if count == 0 {
                    usize::from(lead)
                } else {
                    b[2..2 + count]
                        .iter()
                        .fold(0usize, |n, x| n * 256 + usize::from(*x))
                };
                if length > 1 << 20 {
                    return Err(io::Error::other("LDAP frame exceeds limit"));
                }
            }
        }
        self.0.decode(b)
    }
}
impl Encoder<LdapMsg> for Codec {
    type Error = io::Error;
    fn encode(&mut self, response: LdapMsg, b: &mut BytesMut) -> io::Result<()> {
        self.0.encode(response, b)
    }
}
