//! A pending order is a durable new-order cooldown, not a ban on retrieval.
//! Mutations use the pair lock. The separate flight lock never blocks TLS reads.
use super::*;
use fs_ops::CertificateDirectoryFd;
use serde::{Deserialize, Serialize};
type Error = AcmeCertificateInstallError;

const JOURNAL: &str = ".issuance.json";
const TEMP: &str = ".issuance.tmp";
const KEY: &str = ".issuance.key";
const MAX_RECORD: usize = 8192;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    id: String,
    scope: [u8; 32],
    account: [u8; 32],
    url: String,
    retry_after: u64,
}

fn invalid() -> Error {
    Error::Transaction("invalid or superseded ACME issuance state".into())
}

fn read(dir: &Path) -> Result<Option<Record>, Error> {
    let path = dir.join(JOURNAL);
    let file = match fluxheim_config::fs_trust::open_confidential_file(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::Io { path, error }),
    };
    let mut bytes = Vec::new();
    file.take(MAX_RECORD as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Error::Io {
            path: path.clone(),
            error,
        })?;
    let damaged = || Error::UnsafePath {
        path: path.clone(),
        message:
            "invalid ACME pending order record; check CA status before using discard-pending-order"
                .into(),
    };
    if bytes.len() > MAX_RECORD {
        return Err(damaged());
    }
    let record: Record = serde_json::from_slice(&bytes).map_err(|_| damaged())?;
    if record.id.len() != 32 || !record.id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(damaged());
    }
    Ok(Some(record))
}

pub(super) fn check_current(dir: &Path, id: &str) -> Result<(), Error> {
    if read(dir)?.is_some_and(|r| r.id == id) {
        Ok(())
    } else {
        Err(invalid())
    }
}

// Preserve the existing private metadata, never the key. A replay after the
// rename finds no active order and can finish key retirement idempotently.
pub(super) fn retire_exposed_order(
    dir: &Path,
    transaction: &str,
    fd: Option<&CertificateDirectoryFd>,
) -> Result<(), Error> {
    // Archive failure must not prolong key exposure. The revocation journal
    // still blocks reuse and keeps the failed archive operation retryable.
    let archived = archive_exposed_order(dir, transaction, fd);
    backup::retire_published_key(&dir.join(KEY), fd)?;
    sync_directory(dir, fd)?;
    archived
}

fn archive_exposed_order(
    dir: &Path,
    transaction: &str,
    fd: Option<&CertificateDirectoryFd>,
) -> Result<(), Error> {
    let source = dir.join(JOURNAL);
    if revocation_fs::certificate_file_exists_regular(dir, &source, fd)? {
        let receipt = dir.join(format!(".revocation-order-{transaction}.json"));
        log::error!(target: "fluxheim::security",
            "pending ACME key may also be compromised; check private revocation order records with the issuer and revoke any issued certificate");
        revocation_fs::ensure_certificate_slot_absent(dir, &receipt, fd)?;
        fs_ops::rename_certificate_file(dir, &source, &receipt, fd)?;
    }
    cleanup_backup(dir, &dir.join(TEMP), fd)?;
    sync_directory(dir, fd)
}

pub(super) fn clear(dir: &Path, fd: Option<&CertificateDirectoryFd>) -> Result<(), Error> {
    // A crash must not leave a resumable journal referring to a wiped key.
    cleanup_backup(dir, &dir.join(JOURNAL), fd)?;
    cleanup_backup(dir, &dir.join(TEMP), fd)?;
    sync_directory(dir, fd)?;
    backup::retire_published_key(&dir.join(KEY), fd)?;
    sync_directory(dir, fd)
}

#[cfg(feature = "acme-client")]
pub use client::discard_pending_order;
#[cfg(feature = "acme-client")]
pub(crate) use client::{Flight, Pending, Receipt, Start, account_binding};

#[cfg(feature = "acme-client")]
mod client {
    use super::*;
    use sha2::{Digest, Sha256};

    pub(crate) struct Flight {
        dir: PathBuf,
        _lock: AcmeMutationLock,
        scope: [u8; 32],
        max_secs: u64,
        directory_url: String,
        installed: Option<[u8; 32]>,
    }

    fn installed(dir: &Path) -> Result<Option<[u8; 32]>, Error> {
        let path = dir.join(MANAGED_FULLCHAIN_FILE);
        acme_certificate_paths::read_bounded_certificate_file(&path)
            .map(|chain| chain.map(|bytes| Sha256::digest(bytes).into()))
            .map_err(|error| Error::Io { path, error })
    }

    pub(crate) struct Receipt {
        _flight: Flight,
        pub(crate) id: String,
    }

    pub(crate) struct Pending {
        flight: Flight,
        record: Record,
        key: SecretVec,
    }

    impl Pending {
        #[cfg(test)]
        pub(crate) fn fixture_record_with_url(&self, url: &str) -> Vec<u8> {
            let mut record = serde_json::to_value(&self.record).unwrap();
            record["url"] = url.into();
            serde_json::to_vec(&record).unwrap()
        }

        pub(crate) fn csr(&self, domains: &[String]) -> Result<Vec<u8>, Error> {
            let csr =
                acme_key::request_with_key(domains, &self.key).map_err(|_| Error::UnsafePath {
                    path: self.flight.dir.join(KEY),
                    message: "cannot sign request with pending ACME key".into(),
                })?;
            // A manual install or quarantine can supersede an order while
            // the issuer is answering the status request.
            let dir = &self.flight.dir;
            let _lock = InstallLock::acquire(dir)?;
            self.flight.check_pair(directory_fd(dir)?.as_ref())?;
            check_current(dir, &self.record.id)?;
            Ok(csr)
        }

        pub(crate) fn into_parts(self) -> (SecretVec, Receipt) {
            (
                self.key,
                Receipt {
                    _flight: self.flight,
                    id: self.record.id,
                },
            )
        }

        pub(crate) fn url(&self, account: &instant_acme::Account) -> Result<String, Error> {
            if self.record.account != account_binding(account) {
                return Err(Error::Transaction(
                    "pending ACME order belongs to another account; check CA status before using discard-pending-order".into(),
                ));
            }
            Ok(self.record.url.clone())
        }

        pub(crate) fn discard(self) -> Result<(), Error> {
            let dir = &self.flight.dir;
            let _lock = InstallLock::acquire(dir)?;
            let fd = directory_fd(dir)?;
            ensure_no_revocation(dir, fd.as_ref())?;
            check_current(dir, &self.record.id)?;
            clear(dir, fd.as_ref())
        }
    }

    pub(crate) fn account_binding(account: &instant_acme::Account) -> [u8; 32] {
        Sha256::digest(account.id().as_bytes()).into()
    }

    pub(crate) enum Start {
        New(Flight),
        Resume(Pending),
    }

    fn directory_fd(dir: &Path) -> Result<Option<CertificateDirectoryFd>, Error> {
        #[cfg(unix)]
        return open_safe_certificate_directory(dir).map(Some);
        #[cfg(not(unix))]
        {
            let _ = dir;
            Ok(None)
        }
    }

    fn write(
        dir: &Path,
        record: &Record,
        fd: Option<&CertificateDirectoryFd>,
    ) -> Result<(), Error> {
        let bytes = serde_json::to_vec(record).map_err(|_| invalid())?;
        if bytes.len() > MAX_RECORD {
            return Err(invalid());
        }
        let tmp = dir.join(TEMP);
        cleanup_backup(dir, &tmp, fd)?;
        let file = write_new_file(
            dir,
            &tmp,
            &bytes,
            0o600,
            fs_ops::managed_certificate_owner(dir)?,
            fd,
        )?;
        fs_ops::publish_certificate_file(file, dir, &tmp, &dir.join(JOURNAL), fd)?;
        sync_directory(dir, fd)
    }

    fn read_key(dir: &Path) -> Result<SecretVec, Error> {
        let path = dir.join(KEY);
        let mut file =
            fluxheim_config::fs_trust::open_confidential_file(&path).map_err(|error| {
                Error::Io {
                    path: path.clone(),
                    error,
                }
            })?;
        let len = file
            .metadata()
            .map_err(|error| Error::Io {
                path: path.clone(),
                error,
            })?
            .len();
        if len == 0 || len > MAX_PRIVATE_KEY_BYTES as u64 {
            return Err(invalid());
        }
        let mut key = SecretVec::from_fn(len as usize, |_| 0);
        key.with_secret_mut(|buf| file.read_exact(buf))
            .map_err(|error| Error::Io { path, error })?;
        if file.metadata().map_err(|_| invalid())?.len() != len {
            return Err(invalid());
        }
        Ok(key)
    }

    fn lock_flight(storage: &Path, dir: &Path) -> Result<AcmeMutationLock, Error> {
        reject_legacy_certificate(dir)?;
        let lease = dir.join(".issuance");
        ensure_safe_directory(&lease, &managed_certificate_ownership(storage)?)?;
        AcmeMutationLock::try_acquire(&lease)
            .map_err(|error| Error::Io { path: lease, error })?
            .ok_or_else(|| Error::Transaction("ACME issuance already in progress".into()))
    }

    // While revocation is in progress, only its recovery path may retire
    // an order. It may still need the metadata for incident follow-up.
    fn ensure_no_revocation(dir: &Path, fd: Option<&CertificateDirectoryFd>) -> Result<(), Error> {
        revocation_fs::ensure_certificate_slot_absent(
            dir,
            &dir.join(revocation::REVOCATION_JOURNAL_FILE),
            fd,
        )
    }

    /// Forget local recovery state after operator confirmation. Does not
    /// contact the CA, change the installed pair or resolve any revocation.
    pub fn discard_pending_order(
        storage: &Path,
        vhost: &str,
    ) -> Result<(), AcmeCertificateInstallError> {
        let dir = certificate_directory(&managed_certificate_paths(storage, vhost))?;
        let _flight = lock_flight(storage, &dir)?;
        let _lock = InstallLock::acquire(&dir)?;
        // Intentionally independent of parsing: the record may be corrupt.
        let fd = directory_fd(&dir)?;
        ensure_no_revocation(&dir, fd.as_ref())?;
        clear(&dir, fd.as_ref())
    }

    impl Flight {
        fn check_pair(&self, fd: Option<&CertificateDirectoryFd>) -> Result<(), Error> {
            for name in [
                recovery::INSTALL_JOURNAL_FILE,
                revocation::REVOCATION_JOURNAL_FILE,
            ] {
                backup::ensure_backup_slot_is_empty(&self.dir, &self.dir.join(name), fd)?;
            }
            if installed(&self.dir)? != self.installed {
                return Err(invalid());
            }
            Ok(())
        }

        pub(crate) fn begin(
            storage: &Path,
            target: &AcmeRenewalTarget,
            directory_url: String,
            max_secs: u64,
            now: u64,
        ) -> Result<Start, Error> {
            let dir =
                certificate_directory(&managed_certificate_paths(storage, &target.vhost_name))?;
            let lock = lock_flight(storage, &dir)?;
            let mut domains = target.domains.clone();
            domains.sort_unstable();
            let binding =
                serde_json::to_vec(&(&target.issuer, &target.vhost_name, &directory_url, domains))
                    .map_err(|_| invalid())?;
            let _lock = InstallLock::acquire(&dir)?;
            let flight = Self {
                installed: installed(&dir)?,
                dir,
                _lock: lock,
                directory_url,
                scope: Sha256::digest(binding).into(),
                max_secs: max_secs.clamp(1, 7 * 86400),
            };
            let dir = &flight.dir;
            let fd = directory_fd(dir)?;
            ensure_no_revocation(dir, fd.as_ref())?;
            let Some(mut record) = read(dir)? else {
                // A worker may have died before publishing the metadata.
                backup::retire_published_key(&dir.join(KEY), fd.as_ref())?;
                return Ok(Start::New(flight));
            };
            if record.scope != flight.scope {
                log::warn!(target: "fluxheim::acme", "ACME target changed; retiring incompatible pending order");
                clear(dir, fd.as_ref())?;
                return Ok(Start::New(flight));
            }
            if !acme_instant_http::valid_order_url(&flight.directory_url, &record.url) {
                return Err(Error::UnsafePath {
                    path: dir.join(JOURNAL),
                    message: "invalid ACME pending order URL".into(),
                });
            }
            if record.retry_after <= now {
                clear(dir, fd.as_ref())?;
                return Ok(Start::New(flight));
            }
            let latest = now.saturating_add(flight.max_secs);
            if record.retry_after > latest {
                // Persist the clamp so the deadline cannot slide on every restart.
                record.retry_after = latest;
                write(dir, &record, fd.as_ref())?;
            }
            let key = read_key(dir)?;
            Ok(Start::Resume(Pending {
                flight,
                record,
                key,
            }))
        }

        pub(crate) fn reserve(
            self,
            url: String,
            account: [u8; 32],
            key: SecretVec,
            now: u64,
        ) -> Result<Pending, Error> {
            let dir = &self.dir;
            let _lock = InstallLock::acquire(dir)?;
            let fd = directory_fd(dir)?;
            let fd = fd.as_ref();
            self.check_pair(fd)?;
            backup::ensure_backup_slot_is_empty(dir, &dir.join(KEY), fd)?;
            if !acme_instant_http::valid_order_url(&self.directory_url, &url)
                || read(dir)?.is_some()
            {
                return Err(invalid());
            }
            let record = Record {
                id: unique_transaction_id().map_err(|_| invalid())?,
                scope: self.scope,
                account,
                url,
                retry_after: now.saturating_add(self.max_secs),
            };
            let owner = fs_ops::managed_certificate_owner(dir)?;
            let result = key
                .with_secret(|bytes| {
                    write_new_file(dir, &dir.join(KEY), bytes, 0o600, owner, fd).map(drop)
                })
                .and_then(|()| sync_directory(dir, fd))
                .and_then(|()| write(dir, &record, fd));
            if let Err(error) = result {
                clear(dir, fd)?;
                return Err(error);
            }
            Ok(Pending {
                flight: self,
                record,
                key,
            })
        }
    }
}
