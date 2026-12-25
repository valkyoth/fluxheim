use std::error::Error;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[path = "acme_companion_commands.rs"]
mod commands;
#[path = "acme_companion_config.rs"]
mod config_loader;
#[path = "acme_companion_reload.rs"]
mod reload;

use commands::{print_status, print_targets, run_renew};
#[cfg(feature = "acme-client")]
use commands::{run_account_operation, run_doctor, run_revoke};
use reload::request_certificate_reload_for_config;
#[cfg(all(feature = "acme-client", unix, test))]
use reload::{MAX_CERTIFICATE_RELOAD_RESPONSE_BYTES, request_certificate_reload};

#[derive(Debug, Parser)]
#[command(
    version = env!("FLUXHEIM_VERSION"),
    about = "Fluxheim ACME companion for certificate lifecycle operations"
)]
pub struct AcmeCompanionCli {
    /// Path to a Fluxheim TOML configuration file.
    #[arg(short, long, env = "FLUXHEIM_CONFIG")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: AcmeCompanionCommand,
}

#[derive(Debug, Subcommand)]
pub enum AcmeCompanionCommand {
    /// Run ACME issuance/renewal once for all configured ACME vhosts.
    Renew {
        /// Force renewal for every configured ACME vhost, even when certificates are not due.
        #[arg(long)]
        force_renew: bool,

        /// Renew only the named ACME vhost target.
        #[arg(long)]
        vhost: Option<String>,

        /// Do not request a certificate reload from the running gateway after renewal.
        #[arg(long)]
        no_reload: bool,
    },

    /// Print configured ACME renewal targets without contacting an issuer.
    Targets,

    /// Print configured ACME renewal status without contacting an issuer.
    Status {
        /// Show status for only the named ACME vhost target.
        #[arg(long)]
        vhost: Option<String>,
    },

    /// Request certificate-handle reload from the running gateway.
    Reload,

    /// Rotate the private key for an existing ACME account.
    AccountRollover {
        /// Configured issuer name.
        #[arg(long)]
        issuer: String,
        /// Confirm this remote account mutation.
        #[arg(long)]
        confirm: bool,
    },

    /// Deactivate an ACME account and remove its local credentials.
    AccountDeactivate {
        /// Configured issuer name.
        #[arg(long)]
        issuer: String,
        /// Confirm this destructive remote account mutation.
        #[arg(long)]
        confirm: bool,
    },

    /// Resolve pending local credentials from the existing issuer account's current status.
    AccountReconcile {
        #[arg(long)]
        issuer: String,
        /// Confirm local cleanup or restoration. No remote mutation is sent.
        #[arg(long)]
        confirm: bool,
    },

    /// Remove quarantined account credentials after independently confirming deactivation with the issuer.
    AccountConfirmDeactivated {
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        confirm: bool,
    },

    /// Forget a local pending order and its key after checking the issuer's status.
    #[cfg(feature = "acme-client")]
    DiscardPendingOrder {
        #[arg(long)]
        vhost: String,
        /// Confirm loss of retrieval state. This does not cancel the order at the CA.
        #[arg(long)]
        confirm: bool,
    },

    /// Revoke the currently installed certificate for an ACME vhost.
    Revoke {
        /// Configured ACME vhost name.
        #[arg(long)]
        vhost: String,
        #[arg(long, value_enum)]
        reason: Option<RevokeReason>,
        /// Retry this pending transaction without restoring its compromised key.
        #[arg(long)]
        transaction: Option<String>,
        /// Confirm this destructive certificate mutation.
        #[arg(long)]
        confirm: bool,
    },

    /// Resolve a pending local revocation only after independently verifying the CA outcome.
    #[cfg(feature = "acme-client")]
    RevokeReconcile {
        #[arg(long)]
        vhost: String,
        #[arg(long)]
        transaction: String,
        #[arg(long, value_enum)]
        outcome: VerifiedOutcome,
        #[arg(long)]
        confirm: bool,
    },

    /// Retire a compromised key locally without claiming the CA confirmed revocation.
    #[cfg(feature = "acme-client")]
    AbandonCompromised {
        #[arg(long)]
        vhost: String,
        #[arg(long)]
        transaction: String,
        #[arg(long)]
        confirm: bool,
    },

    /// Unlink one retired private key, retaining the quarantined certificate.
    #[cfg(feature = "acme-client")]
    PurgeRevokedKey {
        #[arg(long)]
        vhost: String,
        #[arg(long)]
        transaction: String,
        #[arg(long)]
        confirm: bool,
    },

    /// Validate ACME configuration, storage, account state, and optional issuer connectivity.
    Doctor {
        /// Contact each configured issuer through the bounded ACME HTTP client.
        #[arg(long)]
        online: bool,
    },
}

#[derive(Clone, Debug, clap::ValueEnum)]
pub enum RevokeReason {
    KeyCompromise,
    Superseded,
    CessationOfOperation,
    AffiliationChanged,
}

#[cfg(feature = "acme-client")]
#[derive(Clone, Debug, clap::ValueEnum)]
pub enum VerifiedOutcome {
    Revoked,
    NotRevoked,
}

pub fn run_from_env() -> Result<(), Box<dyn Error + Send + Sync>> {
    run_from_args(std::env::args_os())
}

pub fn run_from_args<I, T>(args: I) -> Result<(), Box<dyn Error + Send + Sync>>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    #[cfg(all(feature = "tls-rustls-backend", not(feature = "tls-openssl")))]
    crate::tls::install_rustls_crypto_provider()?;

    let cli = AcmeCompanionCli::parse_from(args);
    match cli.command {
        AcmeCompanionCommand::Renew {
            force_renew,
            vhost,
            no_reload,
        } => run_renew(
            cli.config.as_deref(),
            force_renew,
            vhost.as_deref(),
            !no_reload,
        ),
        AcmeCompanionCommand::Targets => print_targets(cli.config.as_deref()),
        AcmeCompanionCommand::Status { vhost } => {
            print_status(cli.config.as_deref(), vhost.as_deref())
        }
        AcmeCompanionCommand::Reload => {
            request_certificate_reload_for_config(cli.config.as_deref())
        }
        AcmeCompanionCommand::AccountRollover { issuer, confirm } => {
            if !confirm {
                return Err("account rollover requires --confirm".into());
            }
            #[cfg(feature = "acme-client")]
            return run_account_operation(cli.config.as_deref(), &issuer, "rollover");
            #[cfg(not(feature = "acme-client"))]
            {
                let _ = issuer;
                Err("account rollover requires the acme-client feature".into())
            }
        }
        AcmeCompanionCommand::AccountDeactivate { issuer, confirm } => {
            if !confirm {
                return Err("account deactivation requires --confirm".into());
            }
            #[cfg(feature = "acme-client")]
            return run_account_operation(cli.config.as_deref(), &issuer, "deactivate");
            #[cfg(not(feature = "acme-client"))]
            {
                let _ = issuer;
                Err("account deactivation requires the acme-client feature".into())
            }
        }
        AcmeCompanionCommand::AccountReconcile { issuer, confirm } => {
            if !confirm {
                return Err("account reconciliation requires --confirm".into());
            }
            #[cfg(feature = "acme-client")]
            return run_account_operation(cli.config.as_deref(), &issuer, "reconcile");
            #[cfg(not(feature = "acme-client"))]
            {
                let _ = issuer;
                Err("account reconciliation requires the acme-client feature".into())
            }
        }
        AcmeCompanionCommand::AccountConfirmDeactivated { issuer, confirm } => {
            if !confirm {
                return Err("account confirmation requires --confirm".into());
            }
            #[cfg(feature = "acme-client")]
            return run_account_operation(cli.config.as_deref(), &issuer, "confirm-deactivated");
            #[cfg(not(feature = "acme-client"))]
            {
                let _ = issuer;
                Err("account confirmation requires the acme-client feature".into())
            }
        }
        #[cfg(feature = "acme-client")]
        AcmeCompanionCommand::DiscardPendingOrder { vhost, confirm } => {
            if !confirm {
                return Err("discarding a pending order requires --confirm".into());
            }
            commands::discard_pending_order(cli.config.as_deref(), &vhost)
        }
        #[cfg(feature = "acme-client")]
        AcmeCompanionCommand::RevokeReconcile {
            vhost,
            transaction,
            outcome,
            confirm,
        } => {
            use fluxheim_acme::RevocationAction::*;
            let action = match outcome {
                VerifiedOutcome::Revoked => ConfirmRevoked,
                VerifiedOutcome::NotRevoked => ConfirmNotRevoked,
            };
            commands::resolve_revocation(
                cli.config.as_deref(),
                &vhost,
                &transaction,
                action,
                confirm,
            )
        }
        #[cfg(feature = "acme-client")]
        AcmeCompanionCommand::AbandonCompromised {
            vhost,
            transaction,
            confirm,
        } => commands::resolve_revocation(
            cli.config.as_deref(),
            &vhost,
            &transaction,
            fluxheim_acme::RevocationAction::AbandonCompromised,
            confirm,
        ),
        #[cfg(feature = "acme-client")]
        AcmeCompanionCommand::PurgeRevokedKey {
            vhost,
            transaction,
            confirm,
        } => commands::resolve_revocation(
            cli.config.as_deref(),
            &vhost,
            &transaction,
            fluxheim_acme::RevocationAction::PurgeRetiredKey,
            confirm,
        ),
        AcmeCompanionCommand::Revoke {
            vhost,
            reason,
            transaction,
            confirm,
        } => {
            if !confirm {
                return Err("certificate revocation requires --confirm".into());
            }
            #[cfg(feature = "acme-client")]
            return run_revoke(
                cli.config.as_deref(),
                &vhost,
                reason,
                transaction.as_deref(),
            );
            #[cfg(not(feature = "acme-client"))]
            {
                let _ = (vhost, reason, transaction);
                Err("certificate revocation requires the acme-client feature".into())
            }
        }
        AcmeCompanionCommand::Doctor { online } => {
            #[cfg(feature = "acme-client")]
            return run_doctor(cli.config.as_deref(), online);
            #[cfg(not(feature = "acme-client"))]
            {
                let _ = online;
                Err("ACME doctor requires the acme-client feature".into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(all(feature = "acme-client", unix))]
    use super::request_certificate_reload;
    #[cfg(any(feature = "acme", feature = "acme-client"))]
    use super::run_from_args;

    #[cfg(any(feature = "acme", feature = "acme-client"))]
    #[test]
    fn targets_requires_valid_config_path() {
        let dir = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
        let path = dir.path().join("missing.toml");
        let error = run_from_args([
            "fluxheim-acme",
            "--config",
            path.to_str().unwrap(),
            "targets",
        ])
        .unwrap_err();
        assert!(
            matches!(error.downcast_ref::<fluxheim_config::ConfigLoadError>(),
            Some(fluxheim_config::ConfigLoadError::Read(e)) if e.kind() == std::io::ErrorKind::NotFound),
            "{error}"
        );
    }

    #[cfg(feature = "acme-client")]
    #[test]
    fn destructive_acme_commands_require_explicit_confirmation() {
        let rollover = run_from_args([
            "fluxheim-acme",
            "account-rollover",
            "--issuer",
            "letsencrypt",
        ])
        .unwrap_err();
        assert!(rollover.to_string().contains("requires --confirm"));

        let deactivate = run_from_args([
            "fluxheim-acme",
            "account-deactivate",
            "--issuer",
            "letsencrypt",
        ])
        .unwrap_err();
        assert!(deactivate.to_string().contains("requires --confirm"));
        let reconcile = run_from_args([
            "fluxheim-acme",
            "account-reconcile",
            "--issuer",
            "letsencrypt",
        ])
        .unwrap_err();
        assert!(reconcile.to_string().contains("requires --confirm"));

        let revoke = run_from_args(["fluxheim-acme", "revoke", "--vhost", "example"]).unwrap_err();
        assert!(revoke.to_string().contains("requires --confirm"));
        for mut args in [
            vec!["fluxheim-acme", "discard-pending-order"],
            vec!["fluxheim-acme", "revoke", "--reason", "key-compromise"],
            vec![
                "fluxheim-acme",
                "revoke-reconcile",
                "--transaction",
                "id",
                "--outcome",
                "revoked",
            ],
            vec!["fluxheim-acme", "purge-revoked-key", "--transaction", "id"],
            vec![
                "fluxheim-acme",
                "abandon-compromised",
                "--transaction",
                "id",
            ],
        ] {
            args.extend(["--vhost", "example"]);
            assert!(
                run_from_args(args)
                    .unwrap_err()
                    .to_string()
                    .contains("requires --confirm")
            );
        }
    }

    #[cfg(feature = "acme-client")]
    #[test]
    fn discard_pending_order_only_clears_the_named_managed_target() {
        let dir = tempfile::tempdir_in(fluxheim_common::test_support::test_root()).unwrap();
        let root = dir.path().join("storage");
        let config = dir.path().join("fluxheim.toml");
        std::fs::write(
            &config,
            format!(
                r#"
            [server]
            default_vhost = "example"
            [tls]
            enabled = true
            [tls.acme]
            enabled = true
            storage = {}
            contact_email = "test@example.test"
            default_issuer = "fixture"
            automation = "external"
            [tls.acme.renewal]
            reload_after_renewal = false
            [[tls.acme.issuers]]
            name = "fixture"
            directory_url = "https://acme.example.test/directory"
            terms_of_service_agreed = true
            terms_of_service_url = "https://acme.example.test/terms"
            [[vhosts]]
            name = "example"
            hosts = ["example.test"]
            [vhosts.tls]
            enabled = true
            [vhosts.tls.acme]
            enabled = true
        "#,
                toml::Value::String(root.to_str().unwrap().into())
            ),
        )
        .unwrap();
        let paths = fluxheim_acme::managed_certificate_paths(&root, "example");
        let slot = paths.cert_path.parent().unwrap();
        fluxheim_acme::recover_managed_certificate_transaction(&root, "example").unwrap();
        let record = slot.join(".issuance.json");
        std::fs::write(&record, "corrupt").unwrap();
        let run = |vhost| {
            run_from_args([
                "fluxheim-acme",
                "--config",
                config.to_str().unwrap(),
                "discard-pending-order",
                "--vhost",
                vhost,
                "--confirm",
            ])
        };
        let error = run("other").unwrap_err();
        assert!(error.to_string().contains("unknown ACME vhost"), "{error}");
        assert!(record.is_file());
        let legacy = slot.with_file_name("example-50d858e0985ecc7f");
        std::fs::rename(slot, &legacy).unwrap();
        let error = run("example").unwrap_err();
        assert!(
            error.to_string().contains("requires offline migration"),
            "{error}"
        );
        assert!(!slot.exists());
        assert!(legacy.join(".issuance.json").is_file());
        std::fs::rename(&legacy, slot).unwrap();
        run("example").unwrap();
        assert!(!record.exists());
    }

    #[cfg(feature = "acme-client")]
    #[test]
    fn doctor_reports_account_rollover_as_unavailable() {
        assert_eq!(
            super::commands::account_rollover_capability_status(),
            "acme capability: account-rollover=unavailable reason=client-cannot-prejournal-replacement-key"
        );
    }

    #[cfg(all(feature = "acme-client", unix))]
    #[test]
    fn certificate_reload_request_sends_control_command() {
        use std::io::{Read, Write};

        let root = tempfile::Builder::new()
            .prefix("ar-")
            .tempdir_in(std::fs::canonicalize("target").unwrap())
            .unwrap();
        let socket = root.path().join("reload.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0_u8; 64];
            let bytes = stream.read(&mut buffer).unwrap();
            assert_eq!(&buffer[..bytes], b"reload-certificates\n");
            stream.write_all(b"ok\n").unwrap();
        });

        let mut config = crate::config::Config::default();
        config.server.process.certificate_reload_sock = socket;

        request_certificate_reload(&config).unwrap();
        handle.join().unwrap();
    }

    #[cfg(all(feature = "acme-client", unix))]
    #[test]
    fn certificate_reload_response_is_bounded() {
        use std::io::{Read, Write};

        let root = tempfile::Builder::new()
            .prefix("ab-")
            .tempdir_in(std::fs::canonicalize("target").unwrap())
            .unwrap();
        let socket = root.path().join("reload.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0_u8; b"reload-certificates\n".len()];
            stream.read_exact(&mut buffer).unwrap();
            assert_eq!(&buffer, b"reload-certificates\n");
            stream
                .write_all(&[b'x'; super::MAX_CERTIFICATE_RELOAD_RESPONSE_BYTES as usize])
                .unwrap();
            // Keep the write side open. The client must stop at its byte limit
            // without a newline, EOF or a second write racing the client's close.
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            assert_eq!(stream.read(&mut buffer).unwrap(), 0);
        });

        let mut config = crate::config::Config::default();
        config.server.process.certificate_reload_sock = socket;
        let error = request_certificate_reload(&config).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("invalid or incomplete reload reply"),
            "{error}"
        );
        handle.join().unwrap();
    }

    #[cfg(all(feature = "acme-client", unix))]
    #[test]
    fn reload_command_sends_control_command() {
        use std::ffi::OsString;
        use std::io::{Read, Write};

        let root = std::path::PathBuf::from("target").join(format!("ar-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let socket = root.join("reload.sock");
        let config = root.join("fluxheim.toml");
        std::fs::write(
            &config,
            format!(
                r#"
                [server.process]
                certificate_reload_sock = "{}"
                "#,
                socket.display()
            ),
        )
        .unwrap();

        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0_u8; 64];
            let bytes = stream.read(&mut buffer).unwrap();
            assert_eq!(&buffer[..bytes], b"reload-certificates\n");
            stream.write_all(b"ok\n").unwrap();
        });

        run_from_args([
            OsString::from("fluxheim-acme"),
            OsString::from("--config"),
            config.into_os_string(),
            OsString::from("reload"),
        ])
        .unwrap();
        handle.join().unwrap();
    }
}
