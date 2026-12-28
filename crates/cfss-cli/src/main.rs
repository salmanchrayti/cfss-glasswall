use cfss_core::{boxes, BoxId, Policy};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "cfss", about = "Custom File-Centric Strict Sandbox")]
struct Cli {
    /// Root folder for boxes (default: %LOCALAPPDATA%/CFSS/Boxes or ./Boxes)
    #[arg(long, global = true)]
    boxes_root: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a file inside the sandbox
    Run {
        file: PathBuf,
        #[arg(long, default_value = "policies/strict-exe.yaml")]
        policy: PathBuf,
        /// Keep box state between runs (named box if --name is given)
        #[arg(long)]
        persist: bool,
        #[arg(long)]
        name: Option<String>,
    },
    /// Validate a policy file and print its hash
    PolicyCheck { policy: PathBuf },
    /// Box management
    Box {
        #[command(subcommand)]
        cmd: BoxCmd,
    },
}

#[derive(Subcommand)]
enum BoxCmd {
    List,
    /// Create a broker-managed box for the given id and policy_id
    Create {
        id: String,
        #[arg(long)]
        policy_id: String,
    },
    /// Show metadata and existence status for a box
    Details {
        id: String,
    },
    /// Delete a box's state but keep its identity
    Reset {
        id: String,
    },
    /// Delete the box entirely (state + AppContainer profile)
    Purge {
        id: String,
    },
}

fn default_root() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("CFSS").join("Boxes"))
        .unwrap_or_else(|| PathBuf::from("Boxes"))
}

fn load_policy(p: &PathBuf) -> Result<Policy, String> {
    let t = std::fs::read_to_string(p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
    Policy::from_yaml(&t).map_err(|e| e.to_string())
}

fn real_main() -> Result<(), String> {
    let cli = Cli::parse();
    let root = cli.boxes_root.unwrap_or_else(default_root);
    match cli.cmd {
        Cmd::PolicyCheck { policy } => {
            let p = load_policy(&policy)?;
            println!("VALID POLICY  {}  sha256={}", p.policy_id, p.hash());
            println!(
                "Runner execution status: REFUSED (Broker-mediated box ACLs are not implemented)"
            );
            let unsupported = p.unsupported_by_current_runner();
            if unsupported.is_empty() {
                println!(
                    "Runner capability check: no additional unsupported policy fields reported"
                );
            } else {
                println!("Runner capability check: NOT READY");
                for capability in unsupported {
                    println!("  UNSUPPORTED: {capability}");
                }
            }
        }
        Cmd::Run {
            file,
            policy,
            persist,
            name,
        } => {
            let p = load_policy(&policy)?;
            if let Some(n) = &name {
                if n.trim().is_empty() {
                    return Err("box --name must not be empty or whitespace-only".into());
                }
            }
            let file = file
                .canonicalize()
                .map_err(|e| format!("{}: {e}", file.display()))?;
            let box_id = match &name {
                Some(n) => BoxId::named(n),
                None => BoxId::per_file(&boxes::sha256_file(&file).map_err(|e| e.to_string())?),
            };
            let mut _client = cfss_client::BrokerClient::connect().map_err(|e| e.to_string())?;
            let rep = cfss_runner::run(cfss_runner::RunRequest {
                target: &file,
                policy: &p,
                boxes_root: &root,
                box_id,
                persist: persist || name.is_some(),
            })
            .map_err(|e| e.to_string())?;
            print!("{}", rep.render());
        }
        Cmd::Box { cmd } => {
            let mut client = cfss_client::BrokerClient::connect().map_err(|e| e.to_string())?;
            match cmd {
                BoxCmd::List => {
                    for box_id in client.list_boxes().map_err(|e| e.to_string())? {
                        println!("{box_id}");
                    }
                }
                BoxCmd::Create { id, policy_id } => {
                    let parsed = BoxId::parse(&id).ok_or("invalid box id")?;
                    client
                        .create_box(parsed.as_str().to_string(), policy_id)
                        .map_err(|e| e.to_string())?;
                    println!("created {}", parsed.as_str());
                }
                BoxCmd::Details { id } => {
                    let parsed = BoxId::parse(&id).ok_or("invalid box id")?;
                    let d = client
                        .get_box_details(parsed.as_str().to_string())
                        .map_err(|e| e.to_string())?;
                    println!(
                        "id={} exists={} policy_hash={}",
                        d.box_id, d.exists, d.policy_hash
                    );
                }
                BoxCmd::Reset { id } => {
                    let parsed = BoxId::parse(&id).ok_or("invalid box id")?;
                    client
                        .reset_box(parsed.as_str().to_string())
                        .map_err(|e| e.to_string())?;
                    println!("reset {}", parsed.as_str());
                }
                BoxCmd::Purge { id } => {
                    let parsed = BoxId::parse(&id).ok_or("invalid box id")?;
                    client
                        .purge_box(parsed.as_str().to_string())
                        .map_err(|e| e.to_string())?;
                    println!("purged {}", parsed.as_str());
                }
            }
        },
    }
    Ok(())
}

fn main() -> ExitCode {
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cfss: {e}");
            ExitCode::FAILURE
        }
    }
}
