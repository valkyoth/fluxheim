use super::{Action, Cli};
use clap::{CommandFactory, Parser, error::ErrorKind};

const CHECKS: &[&[&str]] = &[
    &["--check-config"],
    &["--validate-config"],
    &["--check-tls-storage"],
    &["--reload-from", "old.toml"],
];

const COMMANDS: &[&[&str]] = &[
    #[cfg(feature = "proxy")]
    &["upgrade"],
    #[cfg(feature = "proxy")]
    &["handoff-worker"],
    &["snapshot", "--store", "store"],
    &["rollback", "--store", "store"],
    &["snapshots", "--store", "store"],
    &["crypto"],
    &["acme-renew", "--force-renew"],
    &["acme-init", "letsencrypt", "--non-interactive"],
    &["cache-keygen"],
    &["cache-warm"],
    &["cache-key", "--path", "/"],
    &["cache-lookup", "--path", "/"],
];

fn parse(first: &[&str], second: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(
        ["fluxheim", "--config", "example.toml"]
            .into_iter()
            .chain(first.iter().copied())
            .chain(second.iter().copied()),
    )
}

#[test]
fn action_matrix_covers_every_compiled_command_in_both_orders() {
    let definition = Cli::command();
    assert_eq!(definition.get_subcommands().count(), COMMANDS.len());
    for command in COMMANDS {
        assert!(definition.find_subcommand(command[0]).is_some());
        assert!(matches!(
            parse(command, &[]).unwrap().action,
            Action::Command(_)
        ));
        for check in CHECKS {
            assert_eq!(
                parse(check, command).unwrap_err().kind(),
                ErrorKind::ArgumentConflict
            );
            assert!(parse(command, check).is_err());
        }
    }
}

#[test]
fn every_check_is_exclusive_and_serving_requires_no_action() {
    let startup = parse(&[], &[]).unwrap();
    assert!(matches!(startup.action, Action::Serve));
    assert_eq!(
        startup.config.as_deref(),
        Some(std::path::Path::new("example.toml"))
    );
    for mode in CHECKS {
        assert!(parse(mode, &[]).is_ok());
        for other in CHECKS {
            assert_eq!(
                parse(mode, other).unwrap_err().kind(),
                ErrorKind::ArgumentConflict
            );
        }
    }
}

#[test]
fn nested_snapshot_options_preserve_exclusivity_and_help() {
    let nested = [
        "snapshots",
        "--store",
        "store",
        "--integrity-key-file",
        "key",
        "prune",
        "--keep",
        "0",
    ];
    assert!(matches!(
        parse(&nested, &[]).unwrap().action,
        Action::Command(_)
    ));
    for mode in CHECKS {
        assert_eq!(
            parse(mode, &nested).unwrap_err().kind(),
            ErrorKind::ArgumentConflict
        );
        assert!(parse(&nested, mode).is_err());
    }
    assert_eq!(
        parse(&nested, &["--help"]).unwrap_err().kind(),
        ErrorKind::DisplayHelp
    );
    assert_eq!(
        parse(&[], &["--version"]).unwrap_err().kind(),
        ErrorKind::DisplayVersion
    );
    assert_eq!(
        parse(&["--validate-config"], &["--help"])
            .unwrap_err()
            .kind(),
        ErrorKind::DisplayHelp
    );
}
