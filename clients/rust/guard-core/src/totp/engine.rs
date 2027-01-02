use crate::{GuardError, TotpCode};
use totp_rs::TOTP;

// TOTP fields are public, so callers can bypass the URI parser.
pub(super) fn validate(totp: &TOTP) -> Result<u32, GuardError> {
    if totp.secret.len() < 16 {
        return Err(GuardError::InvalidUri("invalid TOTP secret length".into()));
    }
    if !(6..=8).contains(&totp.digits) {
        return Err(GuardError::InvalidUri("invalid TOTP digits".into()));
    }
    u32::try_from(totp.step)
        .ok()
        .filter(|&period| period != 0)
        .ok_or_else(|| GuardError::InvalidUri("invalid TOTP period".into()))
}

pub fn generate(totp: &TOTP) -> Result<TotpCode, GuardError> {
    let period = validate(totp)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| GuardError::Crypto(e.to_string()))?
        .as_secs();
    let step = totp.step;
    let valid_until = now
        .checked_add(step - now % step)
        .and_then(|end| i64::try_from(end).ok())
        .ok_or_else(|| GuardError::Crypto("TOTP expiry out of range".into()))?;
    Ok(TotpCode {
        code: totp.generate(now),
        valid_until,
        period,
    })
}
