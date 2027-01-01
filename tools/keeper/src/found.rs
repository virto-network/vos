//! A home founded: the credential chip and `Homes` installed at its agent,
//! the space's handle and onions set, the policy configured, the pool
//! stocked, and the claims opened once all of it is there. Each step is
//! taken only where the home lacks it, so the same founding may run again:
//! after one cut short, or to compare a home with its file.

use std::fmt;

use vos_agent_abi::ids::InstanceId;
use vos_agent_abi::{Decode, Encode, SpaceId};
use vos_credentials::wire::{CredentialError, MAX_DIFFICULTY, MAX_ONIONS, Onion, Open, REGISTRAR};
use vos_homes::wire::{HomesError, Terms};
use vos_light::space::KnownHome;
use vos_personal::wire::{PERSONAL, Policy};
use vos_wire::ingress::Install;

use crate::config::{Span, policy_differences};
use crate::nodes::Agent;
use crate::{Keeper, KeeperError, Nodes, Outcome, decoded, unprivileged};

/// The role byte of the operator key at the home's agent, for the credential
/// chip's `registrar` and for `Homes`' `operator`: an agent grants a caller
/// one byte.
const OPERATOR_ROLE: u8 = 1;

/// Agents made at once as the pool is filled.
const AT_ONCE: usize = 16;

/// The open claim's terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opening {
    /// The leading zero bits a claim's work is asked.
    pub difficulty: u8,
    /// The members a period admits; 0 keeps the claims closed.
    pub cap: u32,
    pub period_ms: u64,
}

impl fmt::Display for Opening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Opening {
            difficulty,
            cap,
            period_ms,
        } = *self;
        if cap == 0 {
            return f.write_str("closed");
        }
        let period = Span(period_ms);
        write!(f, "difficulty {difficulty}, {cap} claims every {period}")
    }
}

/// What a home is to be.
#[derive(Clone, Debug)]
pub struct Founding {
    /// The credential chip's instance at the home's agent.
    pub credentials: InstanceId,
    /// The space's handle; drawn at random if none is named.
    pub handle: Option<[u8; 32]>,
    pub onions: Vec<Onion>,
    pub opening: Opening,
    pub policy: Policy,
    /// The agents the pool is filled to.
    pub pool: u32,
}

/// The chips' packages, their ELFs.
pub struct Packages {
    pub credentials: Vec<u8>,
    pub homes: Vec<u8>,
    pub personal: Vec<u8>,
}

/// What a founding did, or found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Missing, and done; or changed, as asked.
    Done(String),
    /// There already, as the founding wants it.
    Found(String),
    /// There, other than the founding wants it, and left so.
    Differs(String),
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (mark, what) = match self {
            Step::Done(what) => ("done", what),
            Step::Found(what) => ("found", what),
            Step::Differs(what) => ("differs", what),
        };
        write!(f, "{mark}: {what}")
    }
}

/// The home as its chips hold it; nothing where one is not installed.
#[derive(Default)]
struct Held {
    credentials: bool,
    homes: bool,
    handle: Option<[u8; 32]>,
    onions: Vec<Onion>,
    opening: Option<Opening>,
    terms: Option<Terms>,
    /// A member was enrolled, or an agent claimed.
    used: bool,
}

impl<N: Nodes> Keeper<N> {
    /// Found the home as `founding` states it, from `packages`, at its agent
    /// (made before, in a founded space). What the home holds already is
    /// left as it is; where that differs from `founding`, the claims' terms,
    /// the onions and the policy are set anew if `change` says so, the
    /// policy for the claims to come. `report` is given each step as it is
    /// taken: the home, as a device is told of it.
    ///
    /// Refused with nothing written: terms no chip takes, an agent of no
    /// space, another handle than the one the home holds, an instance
    /// another chip holds.
    pub fn found(
        &self,
        founding: &Founding,
        packages: &Packages,
        change: bool,
        report: &mut dyn FnMut(Step),
    ) -> Result<KnownHome, KeeperError> {
        let agent = self.checked(founding)?;
        let held = self.held(founding)?;
        self.install_missing(founding, &held, packages, report)?;
        let handle = self.handle(founding, &held, report)?;
        let onions = self.onions(founding, &held, change, report)?;
        self.terms(founding, &held, change, report)?;
        self.pool(founding, &packages.personal, report)?;
        self.opening(founding, &held, change, report)?;
        Ok(KnownHome {
            home: vos_light::home::Home {
                space: agent.space.0,
                handle,
                agent: self.home.agent.0,
                identity: agent.identity,
                homes: self.home.homes,
                credentials: founding.credentials,
            },
            onions,
        })
    }

    /// The home's agent, once `founding` holds nothing its chips refuse.
    fn checked(&self, founding: &Founding) -> Result<Agent, KeeperError> {
        let refused = |why: String| Err(KeeperError::Home(why));
        if founding.credentials == self.home.homes {
            return refused("the credential chip and `Homes` are named one instance".into());
        }
        if self.home.personal != PERSONAL {
            return refused(format!(
                "`Personal` at instance {}: devices look for it at {}",
                self.home.personal.0, PERSONAL.0
            ));
        }
        if founding.handle == Some([0; 32]) {
            return refused("a handle of zeros is none".into());
        }
        let opening = founding.opening;
        if opening.difficulty > MAX_DIFFICULTY || opening.period_ms == 0 {
            return refused(format!(
                "the claims' terms: a difficulty of at most {MAX_DIFFICULTY}, a period above 0"
            ));
        }
        let mut keys: Vec<_> = founding.onions.iter().map(|onion| onion.key).collect();
        keys.sort_unstable();
        keys.dedup();
        if keys.is_empty() || keys.len() > MAX_ONIONS || keys.len() != founding.onions.len() {
            return refused(format!("the onions: 1 to {MAX_ONIONS}, each once"));
        }
        let id = self.home.agent;
        let Some(agent) = self.nodes.agent(id)? else {
            return refused(format!(
                "no agent {}: make it first (`vos agent create`)",
                id.0
            ));
        };
        if agent.space == SpaceId::NONE {
            return refused(format!(
                "agent {} belongs to no space, so no member can claim at it: \
                 found the space (`vos space up`) before making the agent",
                id.0
            ));
        }
        Ok(agent)
    }

    fn held(&self, founding: &Founding) -> Result<Held, KeeperError> {
        let mut held = Held::default();
        let at = founding.credentials;
        if self.installed(at, "the credential chip", |schema| schema.credentials)? {
            held.credentials = true;
            let handle: [u8; 32] = self.credential(at, "handle")?;
            held.handle = (handle != [0; 32]).then_some(handle);
            held.onions = self.credential(at, "onions")?;
            held.opening = self
                .credential::<Option<Open>>(at, "opening")?
                .map(|open| Opening {
                    difficulty: open.difficulty,
                    cap: open.cap,
                    period_ms: open.period_ms,
                });
            held.used = self.credential::<u64>(at, "count")? > 0;
        }
        let stock = vos_light::method_id("stock");
        let homes = |schema: &vos_agent_abi::schema::Schema| {
            schema.methods.iter().any(|method| method.id.0 == stock)
        };
        if self.installed(self.home.homes, "`Homes`", homes)? {
            held.homes = true;
            held.terms = self.query("configured", ())?;
            let counts = self.tally()?;
            held.used |= counts.claimed + counts.assigned > 0;
        }
        if let (Some(held), Some(wanted)) = (held.handle, founding.handle)
            && held != wanted
        {
            return Err(KeeperError::Home(format!(
                "the home's handle is {}, set for good, not the file's",
                hex::encode(held)
            )));
        }
        if let Some(terms) = held.terms
            && terms.instance != PERSONAL.0
        {
            return Err(KeeperError::Home(format!(
                "`Homes` is configured with `Personal` at instance {}, where its pool holds it: \
                 devices look for it at {}",
                terms.instance, PERSONAL.0
            )));
        }
        Ok(held)
    }

    /// Whether `instance` of the home's agent holds the chip `is` knows:
    /// refused when it holds another.
    fn installed(
        &self,
        instance: InstanceId,
        chip: &str,
        is: impl Fn(&vos_agent_abi::schema::Schema) -> bool,
    ) -> Result<bool, KeeperError> {
        match self.nodes.schema(self.home.agent, instance)? {
            None => Ok(false),
            Some(schema) if is(&schema) => Ok(true),
            Some(_) => Err(KeeperError::Home(format!(
                "instance {} of agent {} holds a chip other than {chip}",
                instance.0, self.home.agent.0
            ))),
        }
    }

    fn install_missing(
        &self,
        founding: &Founding,
        held: &Held,
        packages: &Packages,
        report: &mut dyn FnMut(Step),
    ) -> Result<(), KeeperError> {
        let chips = [
            (
                "the credential chip",
                held.credentials,
                founding.credentials,
                &packages.credentials,
                REGISTRAR,
            ),
            (
                "`Homes`",
                held.homes,
                self.home.homes,
                &packages.homes,
                "operator",
            ),
        ];
        for (chip, installed, instance, elf, role) in chips {
            let what = format!("{chip} installed at instance {}", instance.0);
            if installed {
                report(Step::Found(what));
                continue;
            }
            let install = Install {
                instance,
                elf: elf.clone(),
                roles: vec![(role.as_bytes().to_vec(), OPERATOR_ROLE)],
            };
            self.nodes.install(self.home.agent, &install)?;
            report(Step::Done(what));
        }
        Ok(())
    }

    fn handle(
        &self,
        founding: &Founding,
        held: &Held,
        report: &mut dyn FnMut(Step),
    ) -> Result<[u8; 32], KeeperError> {
        if let Some(handle) = held.handle {
            report(Step::Found(format!("the handle {}", hex::encode(handle))));
            return Ok(handle);
        }
        let handle = match founding.handle {
            Some(handle) => handle,
            None => {
                let mut drawn = [0; 32];
                getrandom::getrandom(&mut drawn)
                    .map_err(|error| KeeperError::Home(format!("no randomness: {error}")))?;
                drawn
            }
        };
        self.registrar(founding.credentials, "found", handle)?;
        report(Step::Done(format!("the handle {}", hex::encode(handle))));
        Ok(handle)
    }

    /// The home's onions after: what its devices are told.
    fn onions(
        &self,
        founding: &Founding,
        held: &Held,
        change: bool,
        report: &mut dyn FnMut(Step),
    ) -> Result<Vec<Onion>, KeeperError> {
        let sorted = |onions: &[Onion]| {
            let mut keys: Vec<_> = onions
                .iter()
                .map(|onion| (onion.key, onion.ssh_host_key))
                .collect();
            keys.sort_unstable();
            keys
        };
        let wanted = &founding.onions;
        if sorted(&held.onions) == sorted(wanted) {
            report(Step::Found(format!("the onion set, of {}", wanted.len())));
            return Ok(held.onions.clone());
        }
        if !held.onions.is_empty() && !change {
            report(Step::Differs(format!(
                "the onions: the home holds {}, the file another set of {}",
                held.onions.len(),
                wanted.len()
            )));
            return Ok(held.onions.clone());
        }
        self.registrar(founding.credentials, "set_onions", wanted.clone())?;
        report(Step::Done(format!("the onion set, of {}", wanted.len())));
        Ok(wanted.clone())
    }

    fn terms(
        &self,
        founding: &Founding,
        held: &Held,
        change: bool,
        report: &mut dyn FnMut(Step),
    ) -> Result<(), KeeperError> {
        let wanted = Terms {
            instance: PERSONAL.0,
            policy: founding.policy,
        };
        let differences = match &held.terms {
            None => Vec::new(),
            Some(terms) => {
                let differences = policy_differences(&terms.policy, &wanted.policy);
                if differences.is_empty() {
                    report(Step::Found("the policy configured".into()));
                    return Ok(());
                }
                if !change {
                    for difference in differences {
                        report(Step::Differs(format!("the policy's {difference}")));
                    }
                    return Ok(());
                }
                differences
            }
        };
        self.write::<HomesError>(self.home.homes, "configure", wanted)?;
        if differences.is_empty() {
            report(Step::Done("the policy configured".into()));
        }
        for difference in differences {
            report(Step::Done(format!(
                "the policy's {difference}, for the claims to come"
            )));
        }
        Ok(())
    }

    fn pool(
        &self,
        founding: &Founding,
        personal: &[u8],
        report: &mut dyn FnMut(Step),
    ) -> Result<(), KeeperError> {
        let pooled = self.tally()?.pooled;
        if let Some(next) = self.query::<Option<u32>>("pooled", ())?
            && let Some(agent) = self.nodes.agent(vos_agent_abi::ids::AgentId(next))?
            && agent.replicas != self.replicas
        {
            report(Step::Differs(format!(
                "the pool's replicas: agent {next} was made on {:?}, the file says {:?}, \
                 for the agents made from now on",
                agent.replicas, self.replicas
            )));
        }
        if pooled >= founding.pool {
            report(Step::Found(format!("the pool, of {pooled} agents")));
            return Ok(());
        }
        // The role `stock` asks, seen to before agents are made for it.
        let none = Vec::<u32>::new().encode();
        let stocked = self.privileged(self.home.homes, "stock", &none)?;
        decoded::<u32, HomesError>("stock", stocked)?;
        let after = self.top_up(founding.pool, personal, AT_ONCE)?;
        report(Step::Done(format!(
            "the pool filled from {pooled} agents to {after}"
        )));
        Ok(())
    }

    fn opening(
        &self,
        founding: &Founding,
        held: &Held,
        change: bool,
        report: &mut dyn FnMut(Step),
    ) -> Result<(), KeeperError> {
        let wanted = founding.opening;
        // The chip answers a closed claim's terms as it does those never
        // set: a home someone joined was open before.
        let holds = match held.opening {
            Some(opening) => opening.to_string(),
            None if wanted.cap == 0 || held.used => "closed".into(),
            None => String::new(),
        };
        if holds == wanted.to_string() {
            report(Step::Found(format!("the claims: {wanted}")));
            return Ok(());
        }
        if !holds.is_empty() && !change {
            report(Step::Differs(format!(
                "the claims: {holds} at the home, {wanted} in the file"
            )));
            return Ok(());
        }
        let terms = (wanted.difficulty, wanted.cap, wanted.period_ms);
        self.registrar(founding.credentials, "open", terms)?;
        report(Step::Done(format!("the claims: {wanted}")));
        Ok(())
    }

    fn credential<T: Decode>(&self, at: InstanceId, name: &str) -> Result<T, KeeperError> {
        let outcome = self.nodes.query(self.home.agent, at, name, &[])?;
        decoded::<T, CredentialError>(name, outcome)
    }

    fn registrar(
        &self,
        at: InstanceId,
        name: &str,
        arguments: impl Encode,
    ) -> Result<(), KeeperError> {
        self.write::<CredentialError>(at, name, arguments)
    }

    fn write<E: Decode + Into<KeeperError>>(
        &self,
        at: InstanceId,
        name: &str,
        arguments: impl Encode,
    ) -> Result<(), KeeperError> {
        let outcome = self.privileged(at, name, &arguments.encode())?;
        decoded::<(), E>(name, outcome)
    }

    /// A call of the home's agent under its operator's role, granted if the
    /// call is refused for want of it: no node says what an agent granted.
    fn privileged(
        &self,
        at: InstanceId,
        name: &str,
        arguments: &[u8],
    ) -> Result<Outcome, KeeperError> {
        let agent = self.home.agent;
        let outcome = self.nodes.call(agent, at, name, arguments)?;
        if !unprivileged(&outcome) {
            return Ok(outcome);
        }
        let caller = self.nodes.principal();
        self.nodes.grant(agent, caller, OPERATOR_ROLE)?;
        self.nodes.call(agent, at, name, arguments)
    }
}
