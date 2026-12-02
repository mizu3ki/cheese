use cheese_engine::{
    config::{Config, LogOutput},
    logging,
    service::FetchClient,
};
use clap::{Args, Subcommand};
use tokio::io::{self, AsyncWriteExt};

use crate::ConfigArgs;

#[derive(Args)]
pub(super) struct ToolsArgs {
    #[command(flatten)]
    config: ConfigArgs,

    /// Use this tag instead of the default outbound.
    #[arg(
        short,
        long,
        global = true,
        value_name = "TAG",
        overrides_with = "outbound"
    )]
    outbound: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Fetch HTTP, HTTPS or http3:// URLs and write the response bodies to stdout.
    Fetch {
        #[command(flatten)]
        config: ConfigArgs,

        #[arg(required = true, value_name = "URL")]
        urls: Vec<String>,
    },
}

impl ToolsArgs {
    pub(super) fn run(self, root_config: ConfigArgs) -> Result<(), String> {
        match self.command {
            Command::Fetch { config, urls } => {
                let config = root_config.append(self.config).append(config).load(true)?;
                fetch(&config, self.outbound.as_deref(), &urls)
            }
        }
    }
}

fn fetch(config: &Config, outbound: Option<&str>, urls: &[String]) -> Result<(), String> {
    let mut log = config.log_config().map_err(|error| error.to_string())?;
    if log.output == LogOutput::Stdout {
        log.output = LogOutput::Stderr;
    }
    let dispatch =
        logging::dispatch(&log).map_err(|error| format!("initialize logging: {error}"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("initialize runtime: {error}"))?;
    tracing::dispatcher::with_default(&dispatch, || {
        runtime.block_on(async {
            let client = FetchClient::prepare(config, outbound)
                .await
                .map_err(|error| error.to_string())?;
            let mut stdout = io::stdout();
            for (index, url) in urls.iter().enumerate() {
                client
                    .fetch(url, &mut stdout)
                    .await
                    .map_err(|error| format!("fetch URL {}: {error}", index + 1))?;
                stdout
                    .flush()
                    .await
                    .map_err(|error| format!("write stdout: {error}"))?;
            }
            Ok(())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cli;
    use clap::Parser;
    use std::path::PathBuf;

    #[test]
    fn accepts_config_at_each_command_level_and_outbound_on_either_side_of_fetch() {
        for args in [
            ["-o", "proxy", "fetch", "-c", "fetch.json"],
            ["fetch", "-c", "fetch.json", "-o", "proxy"],
        ] {
            let cli = Cli::try_parse_from(
                ["cheese-box", "-c", "root.json", "tools", "-c", "tools.json"]
                    .into_iter()
                    .chain(args)
                    .chain(["http://localhost/"]),
            )
            .unwrap();
            let crate::Command::Tools(tools) = cli.command else {
                panic!("expected the tools command");
            };
            let Command::Fetch { config, urls } = tools.command;
            assert_eq!(tools.outbound.as_deref(), Some("proxy"));
            assert_eq!(urls, ["http://localhost/"]);
            assert_eq!(
                cli.config.append(tools.config).append(config).config,
                ["root.json", "tools.json", "fetch.json"].map(PathBuf::from)
            );
        }
    }
}
