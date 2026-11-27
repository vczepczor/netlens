use clap::{Parser, Subcommand};

/// NetScope CLI — thin wrapper around `netscope-core` for testing without the desktop UI.
#[derive(Debug, Parser)]
#[command(name = "netscope", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print build information.
    Info,
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        None | Some(Command::Info) => {
            let info = netscope_core::app_info();
            println!("netscope {}", info.version);
            println!("os:             {}", info.os);
            println!("privilege mode: {:?}", info.privilege_mode);
            println!("scope guard:    stub (real logic lands in M2)");
        }
    }

    Ok(())
}
