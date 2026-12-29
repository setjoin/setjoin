//! RFC 3909 cancellation uses a SEQUENCE of one LDAP MessageID.
use ldap3_lber::{common::TagClass, parse::Parser, structure::PL};
pub const OID: &str = "1.3.6.1.1.8";
pub fn target(value: Option<&[u8]>) -> Result<i64, String> {
    let value = value.ok_or_else(|| "cancel request: missing requestValue".to_string())?;
    let decode_error = || "cancel request: malformed requestValue".to_string();
    let (rest, tag) = Parser::new(4).parse(value).map_err(|_| decode_error())?;
    if !rest.is_empty() {
        return Err("cancel request: trailing data after requestValue".into());
    }
    if tag.class != TagClass::Universal || tag.id != 16 {
        return Err(decode_error());
    }
    let PL::C(children) = tag.payload else {
        return Err(decode_error());
    };
    let [integer] = children.as_slice() else {
        return Err(decode_error());
    };
    if integer.class != TagClass::Universal || integer.id != 2 {
        return Err(decode_error());
    }
    let PL::P(bytes) = &integer.payload else {
        return Err(decode_error());
    };
    if bytes.is_empty()
        || bytes.len() > 4
        || matches!(bytes.as_slice(), [0, next, ..] if next & 0x80 == 0)
        || matches!(bytes.as_slice(), [255, next, ..] if next & 0x80 != 0)
    {
        return Err(decode_error());
    }
    let mut id = if bytes[0] & 0x80 == 0 { 0i64 } else { -1i64 };
    for byte in bytes {
        id = (id << 8) | i64::from(*byte)
    }
    if id < 1 {
        return Err(format!("cancel request: invalid cancelID {id}"));
    }
    Ok(id)
}

use ldap3_proto::proto::{LdapMsg, LdapOp, LdapResultCode};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
};
#[derive(Default)]
pub struct Registry(Mutex<HashMap<i32, (bool, tokio::sync::watch::Sender<bool>)>>);
pub struct Registration {
    registry: Arc<Registry>,
    id: i32,
}
impl Drop for Registration {
    fn drop(&mut self) {
        self.registry
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
    }
}
impl Registry {
    pub fn register(
        self: &Arc<Self>,
        message: &LdapMsg,
    ) -> io::Result<(Registration, tokio::sync::watch::Receiver<bool>)> {
        let noncancelable = !matches!(
            message.op,
            LdapOp::SearchRequest(_) | LdapOp::CompareRequest(_)
        );
        let mut entries = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if message.msgid <= 0 || entries.contains_key(&message.msgid) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid or outstanding LDAP message ID",
            ));
        }
        let (sender, receiver) = tokio::sync::watch::channel(false);
        entries.insert(message.msgid, (noncancelable, sender));
        Ok((
            Registration {
                registry: self.clone(),
                id: message.msgid,
            },
            receiver,
        ))
    }
    pub fn cancel(&self, id: i64) -> LdapResultCode {
        let Ok(id) = i32::try_from(id) else {
            return LdapResultCode::NoSuchOperation;
        };
        let entries = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((noncancelable, sender)) = entries.get(&id) else {
            return LdapResultCode::NoSuchOperation;
        };
        if *noncancelable {
            return LdapResultCode::CannotCancel;
        }
        let already_canceled = *sender.borrow();
        if already_canceled || sender.send(true).is_err() {
            return LdapResultCode::NoSuchOperation;
        }
        LdapResultCode::Success
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3_proto::proto::LdapCompareRequest;

    #[test]
    fn only_one_live_registration_can_receive_cancel_for_an_id() -> io::Result<()> {
        let registry = Arc::new(Registry::default());
        let mut message = LdapMsg {
            msgid: 0,
            op: LdapOp::CompareRequest(LdapCompareRequest {
                dn: "cn=a,ou=People,dc=example,dc=test".into(),
                atype: "cn".into(),
                val: b"a".to_vec(),
            }),
            ctrl: vec![],
        };
        assert!(registry.register(&message).is_err());
        message.msgid = 1;
        let (registration, receiver) = registry.register(&message)?;
        assert!(registry.register(&message).is_err());
        assert_eq!(registry.cancel(1), LdapResultCode::Success);
        assert!(*receiver.borrow());
        assert_eq!(registry.cancel(1), LdapResultCode::NoSuchOperation);
        drop(registration);
        let (_next, next_receiver) = registry.register(&message)?;
        assert!(!*next_receiver.borrow());
        drop(next_receiver);
        assert_eq!(registry.cancel(1), LdapResultCode::NoSuchOperation);
        assert!(registry.register(&message).is_err());
        Ok(())
    }
}
