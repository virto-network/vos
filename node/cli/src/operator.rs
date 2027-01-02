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
use vos_wire::ingress::{Install, Response, Retire, Undeleted};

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
            AgentCommand::Delete {
                operator,
                agent,
                yes: false,
            } => Err(format!(
                "this would delete agent {agent} of the node at {}, with its chips and their \
                 state, for good: give --yes to delete it",
                operator.data.display()
            )),
            AgentCommand::Delete {
                operator,
                agent,
                yes: true,
            } => {
                match operator_of(&operator)?
                    .delete(AgentId(agent))
                    .map_err(failed)?
                {
                    Response::Deleted => Ok(()),
                    other => Err(undeleted(&other)),
                }
            }
        }
    }
}

/// Why an agent was not deleted.
fn undeleted(answer: &Response) -> String {
    match answer {
        Response::Undeleted(Undeleted::Replicated) => {
            "the agent has replicas on other nodes, or they are changing".into()
        }
        Response::Undeleted(Undeleted::Representative) => {
            "the agent is the space's representative".into()
        }
        other => format!("{other:?}"),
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
        // The node refuses it too, and answers that it is unavailable.
        if schema.only_merges() {
            return Err(format!(
                "{}: only merge handlers (`#[msg(merge)]`) write the chip's state, and an agent \
                 of a node runs none: let a command (`#[msg]` on `&mut self`) write it",
                self.elf.display()
            ));
        }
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
