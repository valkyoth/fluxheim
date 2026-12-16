use std::error::Error;

use clap::Parser;

use crate::config::Config;

use super::{
    Action, Cli, check_tls_storage, command_dispatch::run_command, validate_runtime_config,
};

pub fn run_from_env() -> Result<(), Box<dyn Error + Send + Sync>> {
    run_from_args(std::env::args_os())
}

pub fn run_from_args<I, T>(args: I) -> Result<(), Box<dyn Error + Send + Sync>>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let Cli { config, action } = Cli::parse_from(args);

    #[cfg(all(feature = "tls-rustls-backend", not(feature = "tls-openssl")))]
    crate::tls::install_rustls_crypto_provider()?;

    let path = config.as_deref();
    match action {
        Action::Command(command) => run_command(&command, path),
        Action::ReloadFrom(old_config_path) => {
            let old_config = load(Some(&old_config_path))?;
            let new_config = load(path)?;
            let impact = fluxheim_config::reload::classify_reload(&old_config, &new_config);
            println!("reload impact: {}", impact.kind());
            if !impact.reasons().is_empty() {
                println!("reasons:");
                for reason in impact.reasons() {
                    println!("- {reason}");
                }
            }
            if impact.is_snapshot_safe() {
                println!("action: snapshot reload is safe");
            } else {
                println!("action: use process restart or unsupported-runtime remediation");
            }
            Ok(())
        }
        Action::CheckConfig => {
            let config = load(path)?;
            super::validate_compiled_module_config(&config)?;
            println!("{config:#?}");
            Ok(())
        }
        Action::ValidateConfig => validate_runtime_config(&load(path)?),
        Action::CheckTlsStorage => check_tls_storage(&load(path)?),
        Action::Serve => {
            let config = load(path)?;
            #[cfg(feature = "proxy")]
            if config.server.process.handoff_slot.is_some() {
                return crate::runtime::handoff::run(config, path);
            }
            crate::runtime::run(config)
        }
    }
}

fn load(path: Option<&std::path::Path>) -> Result<Config, Box<dyn Error + Send + Sync>> {
    let config = Config::load(path)?;
    config.validate()?;
    Ok(config)
}
