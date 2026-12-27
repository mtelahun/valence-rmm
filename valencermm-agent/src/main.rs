use std::path::PathBuf;

use clap::{Parser, Subcommand};
use valencermm_agent::{pairing, remote_shell, service, session, software_install, state};

#[derive(Parser)]
#[command(version, about = "ValenceRMM Agent")]
struct Cli {
    /// Where the Agent keeps its key, certificate and Server details.
    #[arg(long, global = true, default_value_os_t = state::default_dir())]
    state_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Pair this Endpoint with a Server using a Pairing Token.
    Pair {
        pairing_token: String,
        /// The Server's Agent port, as host:port.
        #[arg(long)]
        server: String,
        /// SHA-256 fingerprint of the Server's Agent CA, from the Pairing one-liner.
        #[arg(long)]
        ca_fingerprint: String,
        /// Also install and start the Agent as an OS service (needs root/Administrator).
        #[arg(long)]
        install_service: bool,
    },
    /// Install and start the Agent as an OS service (needs root/Administrator).
    InstallService,
    /// Stop and remove the OS service. Pairing state is kept.
    UninstallService,
    /// Entry point used by the Windows Service Control Manager.
    #[cfg(windows)]
    #[command(hide = true)]
    Service,
    /// What a Console Takeover runs on the desktop of the person at the screen.
    #[cfg(windows)]
    #[command(hide = true)]
    DesktopHelper,
    /// Keep a Session open with the Server (what the service runs).
    Run,
    /// What the one-shot scheduled task of a Software install runs.
    #[command(hide = true)]
    SoftwareInstallRun { id: String },
}

fn main() -> anyhow::Result<()> {
    // Before anything else, the runtime's threads included, can load a DLL.
    remote_shell::restrict_dll_search()?;
    let cli = Cli::parse();
    #[cfg(windows)]
    if let Command::DesktopHelper = cli.command {
        return valencermm_agent::desktop_helper::run();
    }
    run(cli)
}

#[tokio::main]
async fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Pair {
            pairing_token,
            server,
            ca_fingerprint,
            install_service,
        } => {
            let id =
                pairing::pair(&cli.state_dir, &server, &pairing_token, &ca_fingerprint).await?;
            println!("Paired as Endpoint {id}");
            if install_service {
                service::install(&cli.state_dir)?;
                println!(
                    "Installed and started the {} service",
                    service::SERVICE_NAME
                );
            }
        }
        Command::InstallService => {
            service::install(&cli.state_dir)?;
            println!(
                "Installed and started the {} service",
                service::SERVICE_NAME
            );
        }
        Command::UninstallService => {
            service::uninstall()?;
            println!("Removed the {} service", service::SERVICE_NAME);
        }
        #[cfg(windows)]
        Command::Service => return service::run_as_service(&cli.state_dir),
        #[cfg(windows)]
        Command::DesktopHelper => unreachable!("run by main"),
        Command::Run => session::run(&cli.state_dir).await?,
        Command::SoftwareInstallRun { id } => {
            software_install::run_task(&cli.state_dir, &id).await?
        }
    }
    Ok(())
}
