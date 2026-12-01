mod config_input;
mod run;
mod tools;

use std::{env, path::PathBuf, process::ExitCode};

use cheeze_engine::config::Config;
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(flatten)]
    config: ConfigArgs,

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
    /// Check configuration syntax and merging (defaults to config.json).
    Check(ConfigArgs),
    /// Run a SOCKS5 or HTTP proxy (defaults to config.json).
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
        Command::Check(args) => cli.config.append(args).load(false).map(|_| ()),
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
    fn keeps_configuration_paths_from_both_sides_of_check() {
        let cli = Cli::try_parse_from([
            "cheeze-box",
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
