//! Command-line entry point for loading proxy configurations, running the service,
//! and invoking standalone network tools. The runtime API is in [`cheese_engine`].

mod config_input;
mod run;
mod tools;

use std::{env, path::PathBuf, process::ExitCode};

use cheese_engine::config::Config;
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(version, color = clap::ColorChoice::Never)]
struct Cli {
    #[command(flatten)]
    config: ConfigArgs,

    /// Disable color output. Output is already plain text.
    #[arg(
        id = "disable_color",
        long = "disable-color",
        global = true,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        overrides_with = "disable_color"
    )]
    _disable_color: Option<bool>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct ConfigArgs {
    /// Read a configuration file. Use 'stdin' to read standard input.
    #[arg(short = 'c', long, value_name = "FILE")]
    config: Vec<PathBuf>,

    /// Read .json files from a configuration directory.
    #[arg(short = 'C', long, value_name = "DIR")]
    config_directory: Vec<PathBuf>,

    /// Set the working directory before reading configuration.
    #[arg(short = 'D', long, value_name = "DIR", overrides_with = "directory")]
    directory: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Validate merged configuration and DNS capabilities (defaults to config.json).
    Check(ConfigArgs),
    /// Run the configured proxy and DNS services (defaults to config.json).
    Run(ConfigArgs),
    /// Run standalone network tools.
    Tools(tools::ToolsArgs),
}

impl ConfigArgs {
    fn append(mut self, other: Self) -> Self {
        self.config.extend(other.config);
        self.config_directory.extend(other.config_directory);
        self.directory = other.directory.or(self.directory);
        self
    }

    fn load(self, allow_missing_default: bool) -> Result<Config, String> {
        if let Some(directory) = self.directory {
            env::set_current_dir(&directory).map_err(|error| {
                format!("set working directory {}: {error}", directory.display())
            })?;
        }
        config_input::load(self.config, &self.config_directory, allow_missing_default)
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Check(args) => cli
            .config
            .append(args)
            .load(false)
            .and_then(|config| run::check(&config)),
        Command::Run(args) => cli.config.append(args).load(false).and_then(run::run),
        Command::Tools(args) => args.run(cli.config),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_disable_color_at_every_fetch_command_level() {
        for index in 1..=3 {
            let mut args = vec!["cheese-box", "tools", "fetch", "http://localhost/"];
            args.insert(index, "--disable-color");
            assert_eq!(
                Cli::try_parse_from(args).unwrap()._disable_color,
                Some(true)
            );
        }
        let cli = Cli::try_parse_from([
            "cheese-box",
            "tools",
            "fetch",
            "--disable-color=false",
            "http://localhost/",
        ])
        .unwrap();
        assert_eq!(cli._disable_color, Some(false));
    }

    #[test]
    fn keeps_configuration_paths_from_both_sides_of_check() {
        let cli = Cli::try_parse_from([
            "cheese-box",
            "-c",
            "before.json",
            "-C",
            "first",
            "check",
            "-c",
            "after.json",
            "-C",
            "second",
        ])
        .unwrap();
        let Command::Check(args) = cli.command else {
            panic!("expected the check command");
        };
        let config = cli.config.append(args);
        assert_eq!(
            config.config,
            [PathBuf::from("before.json"), PathBuf::from("after.json")]
        );
        assert_eq!(
            config.config_directory,
            [PathBuf::from("first"), PathBuf::from("second")]
        );
    }
}
