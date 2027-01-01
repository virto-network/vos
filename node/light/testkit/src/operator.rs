//! The world as a home's operator has it: the keeper's commands
//! (`vos_keeper::Nodes`) run on the world's agents, so a home here is
//! founded by the code that founds one on nodes.

use std::sync::OnceLock;

use vos_agent_abi::ids::{AgentId, InstanceId, Principal};
use vos_agent_abi::result::Outcome;
use vos_agent_abi::schema::Schema;
use vos_keeper::{Agent, KeeperError, Nodes, Packages};
use vos_testkit::programs::{program_derived, program_package};
use vos_wire::ingress::Install;

use crate::spaces::OPERATOR;
use crate::world::{World, personal_package};

/// The home's chips, from this tree's guests.
pub fn packages() -> &'static Packages {
    static PACKAGES: OnceLock<Packages> = OnceLock::new();
    PACKAGES.get_or_init(|| Packages {
        credentials: program_package("vos-credentials"),
        homes: program_package("vos-homes"),
        personal: program_package("vos-personal"),
    })
}

/// A one-node world: its clock the calls' time.
impl Nodes for &World {
    fn principal(&self) -> Principal {
        OPERATOR
    }

    fn create(&self, _: &[u8]) -> Result<AgentId, KeeperError> {
        Ok(AgentId(self.create_agent()))
    }

    fn agent(&self, agent: AgentId) -> Result<Option<Agent>, KeeperError> {
        Ok(self.created(agent.0))
    }

    /// The package's programs as the node derives them, once a process.
    fn install(&self, agent: AgentId, install: &Install) -> Result<(), KeeperError> {
        let roles: Vec<(&str, u8)> = install
            .roles
            .iter()
            .map(|(name, role)| (std::str::from_utf8(name).expect("a role's name"), *role))
            .collect();
        let packages = packages();
        let (derivation, programs) = if install.elf == packages.personal {
            let package = personal_package();
            let checked = package.checked().expect("a checked package");
            let programs = checked.iter().map(|(_, program)| program.to_vec());
            (package.derivation.clone(), programs.collect::<Vec<_>>())
        } else {
            let name = match &install.elf {
                elf if *elf == packages.credentials => "vos-credentials",
                elf if *elf == packages.homes => "vos-homes",
                _ => panic!("no chip of a home's"),
            };
            let derived = program_derived(name);
            let kernels = derived.kernels.iter().map(|(_, kernel)| kernel.clone());
            let programs = std::iter::once(derived.chip.clone()).chain(kernels);
            (derived.derivation(), programs.collect())
        };
        let programs: Vec<&[u8]> = programs.iter().map(Vec::as_slice).collect();
        self.operated(|spaces| {
            let space = spaces.space_id(agent.0);
            spaces.agents.agent(agent).install_derivation(
                space,
                install.instance,
                derivation,
                &programs,
                &roles,
            );
        });
        Ok(())
    }

    fn grant(&self, agent: AgentId, principal: Principal, role: u8) -> Result<(), KeeperError> {
        self.operated(|spaces| {
            spaces.agents.agent(agent).grant(principal, role);
            if let Principal::Agent(home) = principal {
                spaces.pooled(agent.0, home.0);
            }
        });
        Ok(())
    }

    fn schema(&self, agent: AgentId, instance: InstanceId) -> Result<Option<Schema>, KeeperError> {
        Ok(self.operated(|spaces| spaces.agents.schema(agent, instance)))
    }

    fn call(
        &self,
        agent: AgentId,
        instance: InstanceId,
        name: &str,
        arguments: &[u8],
    ) -> Result<Outcome, KeeperError> {
        Ok(self.operated(|spaces| {
            let mut on = spaces.agents.agent(agent);
            on.call(OPERATOR, instance, name, Encoded(arguments))
                .outcome
        }))
    }

    fn query(
        &self,
        agent: AgentId,
        instance: InstanceId,
        name: &str,
        arguments: &[u8],
    ) -> Result<Outcome, KeeperError> {
        Ok(self.operated(|spaces| {
            spaces
                .agents
                .query(agent, OPERATOR, instance, name, Encoded(arguments))
        }))
    }
}

/// Arguments encoded already.
struct Encoded<'a>(&'a [u8]);

impl vos_agent_abi::Encode for Encoded<'_> {
    fn encode_to(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(self.0);
    }
}
