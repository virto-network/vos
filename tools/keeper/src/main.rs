//! `vos-keeper`: the home's keeper, run on the operator's host under an
//! operator key every node of the home lists (`vos_keeper`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use vos_agent_abi::ids::{AgentId, InstanceId};
use vos_keeper::config::{HomeFile, operator_key};
use vos_keeper::{Change, Home, Keeper, KeeperError, Live, Step};
use vos_node::client::Target;
use vos_node::tls::Trust;
use vos_personal::wire::PERSONAL;

#[derive(Parser)]
#[command(about = "Found a home, and keep its pool of personal agents")]
struct Args {
    /// The home's file, which names the key, the nodes, the home and the
    /// replicas: for `found`, and for the other commands in place of the
    /// options below.
    #[arg(long, conflicts_with_all = ["key", "nodes", "home"])]
    config: Option<PathBuf>,
    /// The operator key's file: its 32-byte seed in hex, as a node's
    /// `operator.key`.
    #[arg(long, required_unless_present = "config")]
    key: Option<PathBuf>,
    /// Each node of the home, by number from 1: its API's socket
    /// (`unix:<path>`) or a loopback gateway's `http://` address.
    #[arg(long = "node", required_unless_present = "config")]
    nodes: Vec<String>,
    /// The home's agent, which holds `Homes` and the credential chip.
    #[arg(long, required_unless_present = "config")]
    home: Option<u32>,
    /// `Homes`' instance there.
    #[arg(long, default_value_t = 3, conflicts_with = "config")]
    homes: u32,
    /// The nodes each new agent is replicated on.
    #[arg(long, value_delimiter = ',', default_values_t = [1, 2, 3], conflicts_with = "config")]
    replicas: Vec<u8>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Found the home its file states, or finish founding it: what is there
    /// is left as it is, and what differs is said. Prints the home's code,
    /// for an app to ship. Fails if the home is not as the file says at the
    /// end.
    Found {
        /// Write nothing: say what differs and what is missing.
        #[arg(long, conflicts_with = "change")]
        check: bool,
        /// Set the claims' terms, the onions and the policy to the file's
        /// where they differ, the policy for the claims to come; open claims
        /// that are closed.
        #[arg(long)]
        change: bool,
        /// Change the onions even to a set that keeps none of the home's.
        #[arg(long, requires = "change")]
        replace_every_onion: bool,
    },
    /// Make and stock agents until the pool holds `to`.
    TopUp {
        #[arg(long)]
        to: u32,
        /// `Personal`'s ELF.
        #[arg(long)]
        elf: PathBuf,
        /// Agents made at once.
        #[arg(long, default_value_t = 16)]
        batch: usize,
    },
    /// Stock agents made otherwise.
    Stock { agents: Vec<u32> },
    /// Finish agents a top-up left unfinished, then stock them.
    Finish {
        #[arg(long)]
        elf: PathBuf,
        agents: Vec<u32>,
    },
    /// Install `Personal` anew over every agent of the pool, a batch at a
    /// time, stopping at the first refusal.
    Upgrade {
        #[arg(long)]
        elf: PathBuf,
        #[arg(long, default_value_t = 16)]
        batch: usize,
    },
    /// The pool's counts.
    Tally,
}

/// The keeper the options name, without a file.
fn keeper(args: &Args) -> Result<Keeper, String> {
    let (Some(key), Some(home)) = (&args.key, args.home) else {
        return Err("--config, or --key, --node and --home".into());
    };
    let targets = args
        .nodes
        .iter()
        .map(|url| Target::new(url, Trust::Loopback).map_err(|error| error.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let live = Live::connect(&targets, operator_key(key)?).map_err(|error| error.to_string())?;
    let home = Home {
        agent: AgentId(home),
        homes: InstanceId(args.homes),
        personal: PERSONAL,
    };
    Ok(Keeper::over(live, home, args.replicas.clone()))
}

/// Found the home of `file`, or only compare the two with no `change` given:
/// its code on the standard output, each step on the error's. An error if
/// the home is not as the file says at the end.
fn found(file: &HomeFile, change: Option<Change>) -> Result<(), String> {
    let (keeper, founding) = (file.keeper()?, file.founding());
    let mut open = false;
    let mut report = |step: Step| {
        open |= step.is_open();
        eprintln!("{step}");
    };
    let home = match change {
        None => keeper.check(&founding, &mut report),
        Some(change) => keeper
            .found(&founding, &file.packages()?, change, &mut report)
            .map(Some),
    };
    let home = home.map_err(|error| match &error {
        KeeperError::Unfinished { agents, .. } => {
            let ids: Vec<String> = agents.iter().map(|agent| agent.0.to_string()).collect();
            format!(
                "{error}\nfinish them (`vos-keeper --config … finish --elf \
                 …/vos-personal.elf {}`), then found again",
                ids.join(" ")
            )
        }
        _ => error.to_string(),
    })?;
    if let Some(home) = home {
        println!("{}", home.code().map_err(|error| error.to_string())?);
    }
    if open {
        return Err(
            "the home is not as its file says: `found` does what a founding cut short left \
             missing, `found --change` also sets what may change"
                .into(),
        );
    }
    Ok(())
}

fn run(args: Args) -> Result<(), String> {
    let file = args.config.as_deref().map(HomeFile::read).transpose()?;
    if let Command::Found {
        check,
        change,
        replace_every_onion,
    } = args.command
    {
        let file = file.ok_or("`found` takes the home's file: --config")?;
        let change = match (check, change, replace_every_onion) {
            (true, ..) => None,
            (_, false, _) => Some(Change::Nothing),
            (_, true, false) => Some(Change::Asked),
            (_, true, true) => Some(Change::EveryOnion),
        };
        return found(&file, change);
    }
    let keeper = match &file {
        Some(file) => file.keeper()?,
        None => keeper(&args)?,
    };
    let read = |path: &PathBuf| {
        std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
    };
    match &args.command {
        Command::Found { .. } => unreachable!("returned above"),
        Command::TopUp { to, elf, batch } => {
            let pooled = keeper
                .top_up(*to, &read(elf)?, *batch)
                .map_err(|error| error.to_string())?;
            println!("pooled {pooled}");
        }
        Command::Stock { agents } => {
            let agents: Vec<AgentId> = agents.iter().copied().map(AgentId).collect();
            let pooled = keeper.stock(&agents).map_err(|error| error.to_string())?;
            println!("pooled {pooled}");
        }
        Command::Finish { elf, agents } => {
            let agents: Vec<AgentId> = agents.iter().copied().map(AgentId).collect();
            let pooled = keeper
                .finish(&agents, &read(elf)?)
                .map_err(|error| error.to_string())?;
            println!("pooled {pooled}");
        }
        Command::Upgrade { elf, batch } => {
            let upgraded = keeper
                .upgrade(&read(elf)?, *batch)
                .map_err(|error| error.to_string())?;
            println!("upgraded {upgraded}");
        }
        Command::Tally => {
            let counts = keeper.tally().map_err(|error| error.to_string())?;
            println!(
                "pooled {} claimed {} assigned {}",
                counts.pooled, counts.claimed, counts.assigned
            );
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("vos-keeper: {error}");
            ExitCode::FAILURE
        }
    }
}
