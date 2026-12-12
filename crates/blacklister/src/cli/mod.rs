//! Command line interface (clap): `serve`, `migrate`, `config check`, `keys`,
//! `import-legacy`, `healthcheck`, `db backup`, `check` and `secrets rotate`.
//!
//! Parsing and printing live here; commands that need the store, the DNS adapter or the
//! engine go through [`crate::wiring::commands`]. Exit codes: 0 success, 1 failure (invalid
//! configuration, failed healthcheck, listed address, failed rotation), 2 usage errors.

mod healthcheck;
pub(crate) mod keys;

use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    process::ExitCode,
};

use blacklister_core::domain::RblZone;
use clap::{Args, Parser, Subcommand};

use crate::{
    config::{Config, LogFormat, Sources},
    wiring::commands::{self, ServeOptions},
};

/// Monitors IP addresses and networks against DNS blocklists (RBLs).
#[derive(Debug, Parser)]
#[command(
    name = "blacklister",
    version,
    propagate_version = true,
    max_term_width = 100
)]
pub(crate) struct Cli {
    /// TOML configuration file. Without it only `BLACKLISTER_*` environment variables and
    /// defaults apply.
    #[arg(
        long,
        short = 'c',
        global = true,
        env = "BLACKLISTER_CONFIG",
        hide_env_values = true,
        value_name = "PATH"
    )]
    pub(crate) config: Option<PathBuf>,

    /// Log output format; overrides `observability.log_format`.
    #[arg(
        long,
        global = true,
        env = "BLACKLISTER_LOG_FORMAT",
        hide_env_values = true,
        value_enum
    )]
    pub(crate) log_format: Option<LogFormat>,

    /// The command to run.
    #[command(subcommand)]
    pub(crate) command: Command,
}

/// Top-level commands.
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Run the API server, the scan scheduler and the notification dispatcher.
    Serve(ServeArgs),
    /// Apply pending database migrations and exit.
    Migrate,
    /// Inspect the configuration.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Manage API keys.
    #[command(subcommand)]
    Keys(KeysCommand),
    /// Import targets, listing history and the API key of the legacy version.
    #[cfg(feature = "sqlite")]
    ImportLegacy(ImportLegacyArgs),
    /// Probe `/readyz` of a running server (container healthcheck; needs no shell or curl).
    Healthcheck(HealthcheckArgs),
    /// Database maintenance.
    #[command(subcommand)]
    Db(DbCommand),
    /// Look an address up on the RBLs once, without storing anything.
    Check(CheckArgs),
    /// Manage encrypted channel secrets.
    #[command(subcommand)]
    Secrets(SecretsCommand),
}

/// Arguments of `serve`.
#[derive(Debug, Args)]
pub(crate) struct ServeArgs {
    /// Do not run migrations on start, whatever `database.migrate_on_start` says.
    #[arg(long)]
    pub(crate) no_migrate: bool,
}

/// `config` subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum ConfigCommand {
    /// Validate the configuration and print every problem (exit code 1 if there are any).
    Check,
}

/// `keys` subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum KeysCommand {
    /// Create an API key and print its token once.
    Create(keys::CreateKeyArgs),
    /// List API keys (never their secrets).
    List,
}

/// Arguments of `import-legacy`.
#[cfg(feature = "sqlite")]
#[derive(Debug, Args)]
pub(crate) struct ImportLegacyArgs {
    /// The SQLite database of the legacy version (the Prisma `DATABASE_URL` file).
    #[arg(long, value_name = "PATH")]
    pub(crate) sqlite: PathBuf,
    /// Comma-separated IP addresses and CIDR blocks: the old `MONITORED_IPS`.
    #[arg(long, value_name = "LIST", default_value = "")]
    pub(crate) monitored_ips: String,
    /// Comma-separated RBL zones: the old `RBL_DOMAINS_TO_USE`. Empty imports the history of
    /// every zone that exists in the catalog.
    #[arg(long, value_name = "LIST", default_value = "")]
    pub(crate) rbls: String,
    /// The old `API_KEY`, imported as the `legacy` key with scope `checks:run`. Prefer the
    /// environment variable or `legacy.api_key_file` over the command line.
    #[arg(long, env = "API_KEY", hide_env_values = true, value_name = "KEY")]
    pub(crate) api_key: Option<String>,
    /// Print what would be imported without writing anything.
    #[arg(long)]
    pub(crate) dry_run: bool,
}

/// Arguments of `healthcheck`.
#[derive(Debug, Args)]
pub(crate) struct HealthcheckArgs {
    /// URL to probe (`http://` only). Defaults to `/readyz` on `server.listen`, with an
    /// unspecified address replaced by loopback.
    #[arg(long, value_name = "URL")]
    pub(crate) url: Option<String>,
    /// Connect and read timeout in seconds.
    #[arg(long, value_name = "SECONDS", default_value_t = 5)]
    pub(crate) timeout: u64,
}

/// `db` subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum DbCommand {
    /// Write a consistent copy of the SQLite database (`VACUUM INTO`); safe while serving.
    Backup {
        /// Destination file; must not exist.
        path: PathBuf,
    },
}

/// Arguments of `check`.
#[derive(Debug, Args)]
pub(crate) struct CheckArgs {
    /// The IPv4 or IPv6 address to look up.
    pub(crate) ip: IpAddr,
    /// Only these RBL zones (repeatable). Defaults to every enabled zone.
    #[arg(long = "rbl", value_name = "ZONE", value_parser = parse_zone)]
    pub(crate) rbls: Vec<RblZone>,
}

/// What `check` asks the wiring for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckRequest {
    /// The address.
    pub(crate) ip: IpAddr,
    /// Zones to query; empty means all enabled zones.
    pub(crate) rbls: Vec<RblZone>,
}

/// `secrets` subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum SecretsCommand {
    /// Re-encrypt every channel secret with `security.active_encryption_key`.
    Rotate {
        /// Report what would be re-encrypted without writing.
        #[arg(long)]
        dry_run: bool,
    },
}

fn parse_zone(value: &str) -> Result<RblZone, String> {
    RblZone::new(value).map_err(|error| error.to_string())
}

impl Cli {
    /// The configuration sources selected by the global options.
    fn sources(&self) -> Sources {
        Sources {
            file: self.config.clone(),
            log_format: self.log_format,
        }
    }
}

/// Runs a parsed command line and returns the process exit code.
pub(crate) fn run(cli: Cli) -> ExitCode {
    let sources = cli.sources();
    match &cli.command {
        Command::Config(ConfigCommand::Check) => return config_check(&sources),
        Command::Healthcheck(args) => return healthcheck::run(&sources, args),
        _ => {}
    }
    let config = match Config::load(&sources) {
        Ok(config) => config,
        Err(error) => {
            eprint!("{error}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: cannot start the async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(dispatch(cli.command, config)) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

/// Runs the commands that need a loaded configuration.
async fn dispatch(command: Command, config: Config) -> anyhow::Result<ExitCode> {
    match command {
        Command::Serve(args) => {
            let options = ServeOptions {
                migrate: config.database.migrate_on_start && !args.no_migrate,
            };
            // TODO(integrator): `wiring::commands::serve` starts everything (see its docs).
            commands::serve(config, options).await?;
        }
        Command::Migrate => commands::migrate(&config).await?,
        Command::Keys(KeysCommand::Create(args)) => {
            let created = commands::create_key(&config, args.into_request()?).await?;
            print!("{}", keys::render_created(&created));
        }
        Command::Keys(KeysCommand::List) => {
            print!(
                "{}",
                keys::render_list(&commands::list_keys(&config).await?)
            );
        }
        #[cfg(feature = "sqlite")]
        Command::ImportLegacy(args) => return import_legacy(&config, args).await,
        Command::Db(DbCommand::Backup { path }) => {
            ensure_absent(&path)?;
            commands::db_backup(&config, &path).await?;
            println!("backup written to {}", path.display());
        }
        Command::Check(args) => {
            return commands::check(
                &config,
                CheckRequest {
                    ip: args.ip,
                    rbls: args.rbls,
                },
            )
            .await;
        }
        Command::Secrets(SecretsCommand::Rotate { dry_run }) => {
            let report = commands::rotate_secrets(&config, dry_run).await?;
            print!("{}", render_rotation(&report, dry_run));
            if !report.failed.is_empty() {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Config(_) | Command::Healthcheck(_) => {}
    }
    Ok(ExitCode::SUCCESS)
}

/// `config check`: validates and prints a summary without secrets.
fn config_check(sources: &Sources) -> ExitCode {
    match Config::load(sources) {
        Ok(config) => {
            print!("{}", render_summary(&config));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprint!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// A short, secret-free summary of a valid configuration.
fn render_summary(config: &Config) -> String {
    let ids = |ids: Vec<&crate::crypto::keyring::KeyId>| {
        ids.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let resolvers = config
        .dns
        .resolvers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "configuration is valid\n  \
         database:        {:?}\n  \
         listen:          {}\n  \
         resolvers:       {resolvers}\n  \
         schedule:        {}\n  \
         peppers:         {} (active {})\n  \
         encryption keys: {} (active {})\n  \
         email:           {}\n  \
         legacy:          {}\n",
        config.database.url.kind(),
        config.server.listen,
        config.scan.schedule,
        ids(config.security.peppers.ids()),
        config.security.peppers.active_id(),
        ids(config.security.encryption_keys.ids()),
        config.security.encryption_keys.active_id(),
        if config.notify.email.is_some() {
            "enabled"
        } else {
            "disabled"
        },
        if config.legacy.enabled {
            "enabled"
        } else {
            "disabled"
        },
    )
}

fn render_rotation(report: &crate::crypto::keyring::RotationReport, dry_run: bool) -> String {
    use std::fmt::Write as _;

    let verb = if dry_run {
        "would re-encrypt"
    } else {
        "re-encrypted"
    };
    let mut out = format!(
        "{} channel(s): {verb} {}, already current {}, without secret {}\n",
        report.channels, report.rotated, report.current, report.without_secret
    );
    for (channel, reason) in &report.failed {
        let _ = writeln!(out, "  failed {channel}: {reason}");
    }
    out
}

/// `import-legacy`: reads the old database here (no store needed), then imports through the
/// wiring.
#[cfg(feature = "sqlite")]
async fn import_legacy(config: &Config, args: ImportLegacyArgs) -> anyhow::Result<ExitCode> {
    use anyhow::Context as _;

    use crate::{config::SecretString, legacy};

    let data = legacy::read_database(&args.sqlite).await.with_context(|| {
        format!(
            "cannot read the legacy database `{}`",
            args.sqlite.display()
        )
    })?;
    let api_key = args
        .api_key
        .map(SecretString::new)
        .or_else(|| config.legacy.api_key.clone());
    let plan = legacy::ImportPlan::build(
        &data,
        &legacy::PlanInput {
            monitored_ips: &args.monitored_ips,
            rbls: &args.rbls,
            api_key,
            limits: config.scan.cidr_limits,
            allow_private_targets: config.security.allow_private_targets,
        },
    );
    let report = commands::import_legacy(
        config,
        plan,
        legacy::ImportOptions {
            dry_run: args.dry_run,
        },
    )
    .await?;
    print!("{report}");
    Ok(ExitCode::SUCCESS)
}

/// Rejects paths that would make a command overwrite data.
fn ensure_absent(path: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(!path.exists(), "`{}` already exists", path.display());
    Ok(())
}

#[cfg(test)]
mod tests;
