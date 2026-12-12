use std::assert_matches;

use clap::{CommandFactory as _, error::ErrorKind};

use super::*;
use crate::cli::keys::ScopeArg;

fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("blacklister").chain(args.iter().copied()))
}

fn help(args: &[&str]) -> String {
    let error = parse(args).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::DisplayHelp, "{error}");
    error.to_string()
}

#[test]
fn command_definition_is_consistent() {
    Cli::command().debug_assert();
}

#[test]
fn help_snapshots() {
    // The snapshot lists `import-legacy`, which exists only with the `sqlite` feature.
    #[cfg(feature = "sqlite")]
    {
        insta::assert_snapshot!("help", help(&["--help"]));
        insta::assert_snapshot!("help_import_legacy", help(&["import-legacy", "--help"]));
    }
    #[cfg(not(feature = "sqlite"))]
    assert!(!help(&["--help"]).contains("import-legacy"));
    insta::assert_snapshot!("help_keys_create", help(&["keys", "create", "--help"]));
    insta::assert_snapshot!("help_healthcheck", help(&["healthcheck", "--help"]));
    insta::assert_snapshot!("help_check", help(&["check", "--help"]));
}

#[test]
fn global_options_work_after_the_subcommand() {
    let cli = parse(&[
        "serve",
        "--config",
        "/etc/blacklister/config.toml",
        "--no-migrate",
    ])
    .unwrap();
    assert_eq!(
        cli.config,
        Some(PathBuf::from("/etc/blacklister/config.toml"))
    );
    assert_matches!(cli.command, Command::Serve(ServeArgs { no_migrate: true }));

    let cli = parse(&["--log-format", "pretty", "config", "check"]).unwrap();
    assert_eq!(cli.log_format, Some(LogFormat::Pretty));
    assert_matches!(cli.command, Command::Config(ConfigCommand::Check));
    assert!(parse(&["--log-format", "xml", "migrate"]).is_err());
}

#[test]
fn keys_create_requires_name_and_scope() {
    let cli = parse(&[
        "keys",
        "create",
        "--name",
        "bootstrap",
        "--scope",
        "admin",
        "--scope",
        "checks:run",
    ])
    .unwrap();
    let Command::Keys(KeysCommand::Create(args)) = cli.command else {
        panic!("unexpected command");
    };
    assert_eq!(args.name, "bootstrap");
    assert_eq!(args.scopes, [ScopeArg::Admin, ScopeArg::ChecksRun]);
    assert_eq!(args.expires_in_days, None);

    assert_eq!(
        parse(&["keys", "create", "--name", "x"])
            .unwrap_err()
            .kind(),
        ErrorKind::MissingRequiredArgument
    );
    assert_eq!(
        parse(&["keys", "create", "--scope", "read"])
            .unwrap_err()
            .kind(),
        ErrorKind::MissingRequiredArgument
    );
    assert_eq!(
        parse(&["keys", "create", "--name", "x", "--scope", "root"])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidValue
    );
    assert!(
        parse(&[
            "keys",
            "create",
            "--name",
            "x",
            "--scope",
            "read",
            "--expires-in-days",
            "0"
        ])
        .is_err()
    );
    assert_matches!(
        parse(&["keys", "list"]).unwrap().command,
        Command::Keys(KeysCommand::List)
    );
}

#[test]
#[cfg(feature = "sqlite")]
fn import_legacy_arguments() {
    let cli = parse(&[
        "import-legacy",
        "--sqlite",
        "old.db",
        "--monitored-ips",
        "192.0.2.1,198.51.100.0/24",
        "--rbls",
        "zen.spamhaus.org",
        "--dry-run",
    ])
    .unwrap();
    let Command::ImportLegacy(args) = cli.command else {
        panic!("unexpected command");
    };
    assert_eq!(args.sqlite, PathBuf::from("old.db"));
    assert_eq!(args.monitored_ips, "192.0.2.1,198.51.100.0/24");
    assert_eq!(args.rbls, "zen.spamhaus.org");
    assert!(args.dry_run);

    // An empty `$RBL_DOMAINS_TO_USE` is accepted and means "all zones".
    let cli = parse(&["import-legacy", "--sqlite", "old.db", "--rbls", ""]).unwrap();
    let Command::ImportLegacy(args) = cli.command else {
        panic!("unexpected command");
    };
    assert_eq!((args.monitored_ips.as_str(), args.rbls.as_str()), ("", ""));
    assert!(parse(&["import-legacy"]).is_err());
}

#[test]
fn check_parses_addresses_and_zones() {
    let cli = parse(&[
        "check",
        "2001:db8::1",
        "--rbl",
        "ZEN.Spamhaus.org.",
        "--rbl",
        "bl.spamcop.net",
    ])
    .unwrap();
    let Command::Check(args) = cli.command else {
        panic!("unexpected command");
    };
    assert_eq!(args.ip, "2001:db8::1".parse::<IpAddr>().unwrap());
    let zones: Vec<&str> = args.rbls.iter().map(RblZone::as_str).collect();
    assert_eq!(zones, ["zen.spamhaus.org", "bl.spamcop.net"]);
    assert!(parse(&["check", "300.1.1.1"]).is_err());
    assert!(parse(&["check", "192.0.2.1", "--rbl", "localhost"]).is_err());
}

#[test]
fn remaining_commands() {
    assert_matches!(
        parse(&["healthcheck", "--url", "http://127.0.0.1:3000/readyz"])
            .unwrap()
            .command,
        Command::Healthcheck(HealthcheckArgs {
            url: Some(_),
            timeout: 5
        })
    );
    assert_matches!(
        parse(&["db", "backup", "/data/backup.db"]).unwrap().command,
        Command::Db(DbCommand::Backup { .. })
    );
    assert_matches!(
        parse(&["secrets", "rotate", "--dry-run"]).unwrap().command,
        Command::Secrets(SecretsCommand::Rotate { dry_run: true })
    );
    assert_matches!(parse(&["migrate"]).unwrap().command, Command::Migrate);
    assert_eq!(
        parse(&[]).unwrap_err().kind(),
        ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    );
}

#[test]
fn ensure_absent_refuses_to_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    assert!(ensure_absent(&dir.path().join("new.db")).is_ok());
    assert!(ensure_absent(dir.path()).is_err());
}

#[test]
fn rotation_report_rendering() {
    let report = crate::crypto::keyring::RotationReport {
        channels: 3,
        rotated: 1,
        current: 1,
        without_secret: 0,
        failed: vec![(
            blacklister_core::domain::ChannelId::from_uuid(uuid::Uuid::nil()),
            "unknown key".to_owned(),
        )],
    };
    insta::assert_snapshot!(render_rotation(&report, false), @r"
    3 channel(s): re-encrypted 1, already current 1, without secret 0
      failed 00000000-0000-0000-0000-000000000000: unknown key
    ");
}
