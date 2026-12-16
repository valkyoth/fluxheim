use super::{MAX_ADMIN_TOKEN_BYTES, MAX_ADMIN_TOKEN_FILE_BYTES};
use crate::config::AdminConfig;
use std::env;
use std::error::Error;
use std::fs;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

pub(in crate::admin) fn load_operational_token(
    config: &AdminConfig,
    control: &super::AdminToken,
    compliance_required: bool,
) -> Result<Option<super::AdminToken>, Box<dyn Error + Send + Sync>> {
    let Some(path) = config.operational_token_file.as_deref() else {
        return Ok(None);
    };
    let raw = read_secret_file(path)?;
    let value = raw.trim();
    if value.is_empty() || value.len() > MAX_ADMIN_TOKEN_BYTES {
        return Err("operational token is empty or exceeds the token size limit".into());
    }
    if super::constant_time_eq(value.as_bytes(), control) {
        return Err("operational token must differ from the control-plane token".into());
    }
    Ok(Some(super::AdminToken::new(value, compliance_required)))
}

pub(in crate::admin) fn load_admin_token(
    config: &AdminConfig,
) -> Result<Zeroizing<String>, Box<dyn Error + Send + Sync>> {
    let raw = match (&config.token_env, &config.token_file) {
        (Some(env_name), None) => Zeroizing::new(
            env::var(env_name)
                .map_err(|_| format!("admin token env {env_name:?} is missing or not UTF-8"))?,
        ),
        (None, Some(path)) => read_secret_file(path)?,
        _ => return Err("admin token source is invalid".into()),
    };
    let token = Zeroizing::new(raw.trim().to_owned());
    if token.is_empty() {
        Err("admin token cannot be empty".into())
    } else if token.len() > MAX_ADMIN_TOKEN_BYTES {
        Err(format!("admin token cannot exceed {MAX_ADMIN_TOKEN_BYTES} bytes").into())
    } else {
        Ok(token)
    }
}

pub(in crate::admin) fn read_secret_file(
    path: &Path,
) -> Result<Zeroizing<String>, Box<dyn Error + Send + Sync>> {
    let file = fluxheim_config::fs_trust::open_confidential_file(path)?;
    if file.metadata()?.len() > MAX_ADMIN_TOKEN_FILE_BYTES {
        return Err(format!(
            "admin token file is too large; limit is {MAX_ADMIN_TOKEN_FILE_BYTES} bytes"
        )
        .into());
    }
    read_bounded_secret_file(file, MAX_ADMIN_TOKEN_FILE_BYTES)
}

pub(in crate::admin) fn read_bounded_secret_file(
    file: fs::File,
    max_bytes: u64,
) -> Result<Zeroizing<String>, Box<dyn Error + Send + Sync>> {
    // Keep even partially read or non-UTF-8 input in a single wiped allocation.
    let limit = max_bytes.min(MAX_ADMIN_TOKEN_FILE_BYTES).saturating_add(1);
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        usize::try_from(limit)?.saturating_add(1),
    ));
    file.take(limit).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!(
            "admin token file changed while reading and exceeded {max_bytes} bytes"
        )
        .into());
    }
    let value = std::str::from_utf8(&bytes).map_err(|_| "admin token file must contain UTF-8")?;
    Ok(Zeroizing::new(value.to_owned()))
}
