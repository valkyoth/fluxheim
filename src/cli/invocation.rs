use super::CliCommand;
use clap::{ArgMatches, Command, CommandFactory, FromArgMatches, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "fluxheim", version = env!("FLUXHEIM_VERSION"), about = "Fluxheim reverse proxy",
    after_help = "Choose one check, --reload-from or one command. With none, start the gateway. Put --config before the command.")]
struct Arguments {
    /// Path to a Fluxheim TOML configuration file or directory.
    #[arg(short, long, env = "FLUXHEIM_CONFIG")]
    config: Option<PathBuf>,

    /// Validate configuration and print the resolved config.
    #[arg(long)]
    check_config: bool,

    /// Validate configuration without printing the resolved config.
    #[arg(long)]
    validate_config: bool,

    /// Validate TLS certificate/key files and ACME storage permissions.
    #[arg(long)]
    check_tls_storage: bool,

    /// Classify whether OLD_CONFIG can be hot-reloaded into --config.
    #[arg(long, value_name = "OLD_CONFIG")]
    reload_from: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<CliCommand>,
}

/// The main executable performs exactly one action per invocation.
#[derive(Debug)]
pub struct Cli {
    pub config: Option<PathBuf>,
    pub action: Action,
}

#[derive(Debug)]
pub enum Action {
    Serve,
    CheckConfig,
    ValidateConfig,
    CheckTlsStorage,
    ReloadFrom(PathBuf),
    Command(Box<CliCommand>),
}

impl CommandFactory for Cli {
    fn command() -> Command {
        Arguments::command()
    }

    fn command_for_update() -> Command {
        Arguments::command_for_update()
    }
}

impl Parser for Cli {}

impl FromArgMatches for Cli {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        let args = Arguments::from_arg_matches(matches)?;
        let action = match (args.check_config, args.validate_config, args.check_tls_storage,
            args.reload_from, args.command) {
            (false, false, false, None, None) => Action::Serve,
            (true, false, false, None, None) => Action::CheckConfig,
            (false, true, false, None, None) => Action::ValidateConfig,
            (false, false, true, None, None) => Action::CheckTlsStorage,
            (false, false, false, Some(path), None) => Action::ReloadFrom(path),
            (false, false, false, None, Some(command)) => Action::Command(Box::new(command)),
            _ => return Err(Self::command().error(
                clap::error::ErrorKind::ArgumentConflict,
                "choose only one of --check-config, --validate-config, --check-tls-storage, --reload-from or a subcommand",
            )),
        };
        Ok(Self {
            config: args.config,
            action,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        let update = Self::from_arg_matches(matches)?;
        if update.config.is_some() {
            self.config = update.config;
        }
        if !matches!(update.action, Action::Serve) {
            self.action = update.action;
        }
        Ok(())
    }
}

#[derive(Debug, Subcommand)]
pub enum SnapshotCommand {
    /// Show snapshot metadata and integrity status.
    Show { id: String },
    /// Show changed top-level configuration fields.
    Diff { old: String, new: String },
    /// Verify one snapshot's authenticated manifest.
    Verify { id: String },
    /// Check store structure, ancestry, integrity, and temporary files.
    Doctor,
    /// Safely remove old snapshots while retaining protected rollback ancestry.
    Prune {
        #[arg(long)]
        keep: Option<usize>,
        #[arg(long, value_name = "DAYS")]
        older_than_days: Option<u64>,
    },
}
