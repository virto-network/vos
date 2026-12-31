//! The operator's commands, signed by the operator key in a node's data
//! directory for that node: agents, installs and roles.

use ed25519_dalek::SigningKey;
use vos_agent_abi::Decode;
use vos_agent_abi::ids::{AgentId, InstanceId, MethodId, Principal, derive_id};
use vos_agent_abi::records::Derivation;
use vos_agent_abi::result::Outcome;
use vos_agent_abi::schema::Schema;
use vos_node::client::Operator;
use vos_node::{NODE_KEY, OPERATOR_KEY};
use vos_wire::ingress::{Install, Response, Retire, Unmoved};

use crate::args::{AgentCommand, InstallArgs, OperatorArgs, RoleArgs};
use crate::call::{print_admin_answer, said};
use crate::{at, failed, key_bytes};

/// A created agent's id printed, or why there is none.
pub(crate) fn created(
    answer: Result<Response, vos_node::client::ClientError>,
) -> Result<(), String> {
    match answer.map_err(failed)? {
        Response::Created(agent) => {
            println!("{}", agent.0);
            Ok(())
        }
        Response::Unconfirmed(agent) => {
            println!("{}", agent.0);
            eprintln!("vos: a majority of its replicas does not hold it yet");
            Ok(())
        }
        other => {
            let (Ok(text) | Err(text)) = said(&other);
            Err(text)
        }
    }
}

impl AgentCommand {
    pub fn run(self) -> Result<(), String> {
        match self {
            AgentCommand::Create { operator, replicas } => {
                created(operator_of(&operator)?.create_agent(replicas))
            }
            AgentCommand::Reports {
                operator,
                agent,
                every,
            } => print_admin_answer(
                &operator_of(&operator)?
                    .report_every_window(AgentId(agent), every)
                    .map_err(failed)?,
            ),
            AgentCommand::Retire {
                operator,
                agent,
                instance,
                method,
                at_ms,
            } => print_admin_answer(
                &operator_of(&operator)?
                    .retire(&Retire::Previous {
                        agent: AgentId(agent),
                        instance: InstanceId(instance),
                        method: MethodId(derive_id("vos/method/", &method)),
                        at_ms,
                    })
                    .map_err(failed)?,
            ),
            AgentCommand::Replace {
                operator,
                agent,
                remove,
                add,
            } => match operator_of(&operator)?
                .replace(AgentId(agent), remove, add)
                .map_err(failed)?
            {
                Response::Placed(replicas) => {
                    let replicas: Vec<String> = replicas.iter().map(u8::to_string).collect();
                    println!("{}", replicas.join(","));
                    Ok(())
                }
                Response::TimedOut => {
                    Err("not committed in time: the agent's leader goes on with the change".into())
                }
                other => Err(format!("{other:?}")),
            },
            AgentCommand::Delete { operator, agent } => {
                match operator_of(&operator)?
                    .delete(AgentId(agent))
                    .map_err(failed)?
                {
                    Response::Deleted => Ok(()),
                    other => Err(unmoved(&other)),
                }
            }
            AgentCommand::Export {
                operator,
                agent,
                out,
            } => {
                let operator = operator_of(&operator)?;
                let mut file = std::fs::File::create_new(&out).map_err(at(&out))?;
                let exported = match operator.export(AgentId(agent), &mut file) {
                    Ok(None) => file.sync_all().map_err(at(&out)),
                    Ok(Some(answer)) => Err(unmoved(&answer)),
                    Err(error) => Err(failed(error)),
                };
                if exported.is_err() {
                    // Half a file is none.
                    let _ = std::fs::remove_file(&out);
                }
                exported
            }
            AgentCommand::Import { operator, file } => {
                let mut from = std::fs::File::open(&file).map_err(at(&file))?;
                match operator_of(&operator)?.import(&mut from) {
                    Ok(answer @ Response::Unmoved(_)) => Err(unmoved(&answer)),
                    answer => created(answer),
                }
            }
        }
    }
}

/// Why an agent was not deleted, exported or imported.
fn unmoved(answer: &Response) -> String {
    let Response::Unmoved(why) = answer else {
        return format!("{answer:?}");
    };
    match why {
        Unmoved::Replicated => "the agent has replicas on other nodes, or they are changing".into(),
        Unmoved::Representative => "the agent is the space's representative".into(),
        Unmoved::Messaged => {
            "the agent has exchanged messages with another: a copy would lose count of them".into()
        }
        Unmoved::Taken(agent) => {
            format!("the node has an agent {}, or had another one", agent.0)
        }
        Unmoved::Elsewhere => "the agent was made on another node, or in another space".into(),
        Unmoved::Format(format) => format!("the file's format is {format}, which is not read here"),
        Unmoved::Program(program) => format!(
            "the agent runs under another agent program than the node's: {}",
            hex::encode(program.0)
        ),
        Unmoved::Damaged => "the file is no agent's, or is cut short or changed".into(),
        Unmoved::NoTransfer => "the node dropped the copy under way: try again".into(),
    }
}

impl InstallArgs {
    pub fn run(self) -> Result<(), String> {
        let elf = std::fs::read(&self.elf).map_err(at(&self.elf))?;
        // Derived here too, to refuse a package before it is sent and to
        // name its kernels' methods.
        let derived = vos_pvm_compiler::derive(&elf).map_err(at(&self.elf))?;
        let schema = Schema::read(&derived.schema)
            .map_err(|error| format!("{}: its schema: {error:?}", self.elf.display()))?;
        let local = derived.derivation();
        let install = Install {
            instance: InstanceId(self.instance),
            elf,
            roles: self.roles,
        };
        let answer = operator_of(&self.operator)?
            .install(AgentId(self.agent), &install)
            .map_err(failed)?;
        let Response::Ran {
            outcome: Outcome::Done(reply),
            ..
        } = &answer
        else {
            return print_admin_answer(&answer);
        };
        let derivation = Derivation::decode(reply)
            .map(|(derivation, _)| derivation)
            .map_err(|_| format!("an install answered {}", hex::encode(reply)))?;
        if local != derivation {
            eprintln!(
                "warning: the node derived other programs than this vos, with transpiler {} \
                 against {}: the node's are installed",
                derivation.transpiler, local.transpiler
            );
        }
        print!("{}", derived_lines(&derivation, &schema));
        Ok(())
    }
}

/// The programs an install derived, a line each: `done`, then the chip's
/// program, each kernel by its method's name, the ELF and the transpiler
/// version.
fn derived_lines(derivation: &Derivation, schema: &Schema) -> String {
    let mut lines = format!("done\nprogram {}\n", hex::encode(derivation.program.0));
    for kernel in &derivation.kernels {
        let name = schema.method(kernel.method).map_or_else(
            || format!("{:#010x}", kernel.method.0),
            |method| String::from_utf8_lossy(&method.name).into_owned(),
        );
        lines += &format!("kernel {name} {}\n", hex::encode(kernel.program.0));
    }
    lines += &format!(
        "elf {}\ntranspiler {}\n",
        hex::encode(derivation.elf),
        derivation.transpiler
    );
    lines
}

impl RoleArgs {
    pub fn run(self) -> Result<(), String> {
        let key = key_bytes(&self.principal)?;
        let answer = operator_of(&self.operator)?
            .grant(AgentId(self.agent), Principal::Client(key), self.role.0)
            .map_err(failed)?;
        print_admin_answer(&answer)
    }
}

pub(crate) fn operator_of(args: &OperatorArgs) -> Result<Operator, String> {
    let read = |name: &str| {
        let path = args.data.join(name);
        let text = std::fs::read_to_string(&path).map_err(at(&path))?;
        crate::key_bytes(&text)
    };
    let key = SigningKey::from_bytes(&read(OPERATOR_KEY)?);
    let node = vos_wire::ingress::NodeId(read(NODE_KEY)?);
    // On the node's host, its data directory holds its key and its API's
    // socket.
    let target = args.node.target_or(Some(&args.data))?;
    Ok(Operator::signing(&target, key, node))
}
