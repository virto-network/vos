//! A home founded: the credential chip and `Homes` installed at its agent,
//! the space's handle and onions set, the policy configured, the pool
//! stocked, and the claims opened once all of it is there. Each step is
//! taken only where the home lacks it, so a founding cut short is finished
//! by another, and one of a whole home writes nothing it is not asked to.

use std::fmt;

use vos_agent_abi::ids::{AgentId, InstanceId};
use vos_agent_abi::{Decode, Encode, SpaceId};
use vos_credentials::wire::{CredentialError, MAX_DIFFICULTY, MAX_ONIONS, Onion, Open, REGISTRAR};
use vos_homes::wire::{HomesError, Terms};
use vos_light::space::KnownHome;
use vos_personal::wire::{PERSONAL, Policy};
use vos_wire::ingress::Install;

use crate::config::{Span, policy_differences};
use crate::nodes::Agent;
use crate::{Keeper, KeeperError, Nodes, OPERATOR_ROLE, decoded, unprivileged};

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
    /// There already and otherwise than the founding wants it: left so.
    Differs(String),
    /// Not there, and left so.
    Missing(String),
    /// A role given the operator key.
    Granted(String),
    /// What an operator is to know, nothing of it amiss.
    Note(String),
}

impl Step {
    /// Whether it leaves the home other than its file says.
    pub fn is_open(&self) -> bool {
        matches!(self, Step::Differs(_) | Step::Missing(_))
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (mark, what) = match self {
            Step::Done(what) => ("done", what),
            Step::Found(what) => ("found", what),
            Step::Differs(what) => ("differs", what),
            Step::Missing(what) => ("missing", what),
            Step::Granted(what) => ("granted", what),
            Step::Note(what) => ("note", what),
        };
        write!(f, "{mark}: {what}")
    }
}

/// What a founding may change of what the home holds already.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Nothing,
    /// The claims' terms, the policy, and the onions, one of the home's at
    /// least kept.
    Asked,
    /// The same, and the onions to a set that keeps none of the home's.
    EveryOnion,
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
}

impl Held {
    /// Whether every step before the pool's was taken: what tells a home
    /// founded from one a founding was cut short at.
    fn whole(&self) -> bool {
        self.credentials
            && self.homes
            && self.handle.is_some()
            && !self.onions.is_empty()
            && self.terms.is_some()
    }
}

/// One founding as it runs, or one check.
struct Run<'a, N> {
    keeper: &'a Keeper<N>,
    founding: &'a Founding,
    /// None, and nothing is written.
    packages: Option<&'a Packages>,
    change: Change,
    held: Held,
    /// The home was whole before the run.
    whole: bool,
    /// The run granted the operator key its role.
    granted: bool,
    /// A chip took the operator key's role.
    taken: bool,
    report: &'a mut dyn FnMut(Step),
}

impl<N: Nodes> Keeper<N> {
    /// Found the home as `founding` states it, from `packages`, at its agent
    /// (made before, in a founded space), or finish founding it. What the
    /// home holds already is left as it is; where that differs from
    /// `founding`, `change` says what is set anew, the policy for the claims
    /// to come. `report` is given each step as it is taken: the home, as a
    /// device is told of it.
    ///
    /// With [`Change::Nothing`], a home whole already is written nothing:
    /// its pool is [`Keeper::top_up`]'s to fill, and claims that are closed
    /// stay so.
    ///
    /// The operator key is granted its role ([`OPERATOR_ROLE`]) when a write
    /// is refused for want of it.
    ///
    /// Refused with nothing written: terms no chip takes, an agent of no
    /// space, another handle than the one the home holds, an instance
    /// another chip holds, other instances than the home's, an onion set
    /// `change` does not allow.
    pub fn found(
        &self,
        founding: &Founding,
        packages: &Packages,
        change: Change,
        report: &mut dyn FnMut(Step),
    ) -> Result<KnownHome, KeeperError> {
        let known = self.run(founding, Some(packages), change, report)?;
        Ok(known.expect("a home founded"))
    }

    /// Compare the home with `founding`, writing nothing: `report` is given
    /// what is there, what differs and what is missing. The home, once it
    /// has a handle and onions.
    pub fn check(
        &self,
        founding: &Founding,
        report: &mut dyn FnMut(Step),
    ) -> Result<Option<KnownHome>, KeeperError> {
        self.run(founding, None, Change::Nothing, report)
    }

    fn run(
        &self,
        founding: &Founding,
        packages: Option<&Packages>,
        change: Change,
        report: &mut dyn FnMut(Step),
    ) -> Result<Option<KnownHome>, KeeperError> {
        let agent = self.checked(founding)?;
        let held = self.held(founding)?;
        if change == Change::Asked
            && !held.onions.is_empty()
            && !shared(&held.onions, &founding.onions)
        {
            return Err(KeeperError::Home(
                "the file keeps none of the home's onions: an app with the home's code and a \
                 device that has not read the new set would reach it no more \
                 (`--change --replace-every-onion` sets it all the same)"
                    .into(),
            ));
        }
        let mut run = Run {
            keeper: self,
            founding,
            packages,
            change,
            whole: held.whole(),
            held,
            granted: false,
            taken: false,
            report,
        };
        run.chips()?;
        let handle = run.handle()?;
        let onions = run.onions()?;
        run.terms()?;
        run.pool()?;
        run.opening()?;
        let Some(handle) = handle.filter(|_| !onions.is_empty()) else {
            return Ok(None);
        };
        Ok(Some(KnownHome {
            home: vos_light::home::Home {
                space: agent.space.0,
                handle,
                agent: self.home.agent.0,
                identity: agent.identity,
                homes: self.home.homes,
                credentials: founding.credentials,
            },
            onions,
        }))
    }

    /// The home's agent, once `founding` holds nothing its chips refuse.
    fn checked(&self, founding: &Founding) -> Result<Agent, KeeperError> {
        let refused = |why: String| Err(KeeperError::Home(why));
        if founding.credentials == self.home.homes {
            return refused("the credential chip and `Homes` are named one instance".into());
        }
        self.personal(self.home.personal)?;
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
        }
        let stock = vos_light::method_id("stock");
        let homes = |schema: &vos_agent_abi::schema::Schema| {
            schema.methods.iter().any(|method| method.id.0 == stock)
        };
        if self.installed(self.home.homes, "`Homes`", homes)? {
            held.homes = true;
            held.terms = self.configured()?;
        }
        if let (Some(held), Some(wanted)) = (held.handle, founding.handle)
            && held != wanted
        {
            return Err(KeeperError::Home(format!(
                "the home's handle is {}, set for good, not the file's",
                hex::encode(held)
            )));
        }
        // A founding installs the credential chip, then `Homes`, and sets
        // the handle after both.
        let agent = self.home.agent.0;
        if held.handle.is_some() && !held.homes {
            return Err(KeeperError::Home(format!(
                "the space at agent {agent} is founded and its instance {} holds no `Homes`: a \
                 home's instances never change (to make a space founded otherwise a home, \
                 install `Homes` there first)",
                self.home.homes.0
            )));
        }
        if held.homes && !held.credentials {
            return Err(KeeperError::Home(format!(
                "instance {} of agent {agent} holds `Homes` and instance {} no credential chip: a \
                 home's instances never change",
                self.home.homes.0, at.0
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

    fn credential<T: Decode>(&self, at: InstanceId, name: &str) -> Result<T, KeeperError> {
        let outcome = self.nodes.query(self.home.agent, at, name, &[])?;
        decoded::<T, CredentialError>(name, outcome)
    }
}

/// The onions' keys in order, each with the SSH host key a code pins it by.
fn pairs(onions: &[Onion]) -> Vec<([u8; 32], [u8; 32])> {
    let pair = |onion: &Onion| (onion.key, onion.ssh_host_key);
    let mut pairs: Vec<_> = onions.iter().map(pair).collect();
    pairs.sort_unstable();
    pairs
}

fn shared(held: &[Onion], wanted: &[Onion]) -> bool {
    let wanted = pairs(wanted);
    pairs(held).iter().any(|pair| wanted.contains(pair))
}

impl<N: Nodes> Run<'_, N> {
    fn asked(&self) -> bool {
        self.change != Change::Nothing
    }

    fn report(&mut self, step: Step) {
        (self.report)(step);
    }

    fn chips(&mut self) -> Result<(), KeeperError> {
        let (founding, homes) = (self.founding, self.keeper.home.homes);
        let chips = [
            (
                "the credential chip",
                self.held.credentials,
                founding.credentials,
                self.packages.map(|packages| &packages.credentials),
                REGISTRAR,
            ),
            (
                "`Homes`",
                self.held.homes,
                homes,
                self.packages.map(|packages| &packages.homes),
                "operator",
            ),
        ];
        for (chip, installed, instance, elf, role) in chips {
            let what = format!("{chip} installed at instance {}", instance.0);
            let Some(elf) = elf.filter(|_| !installed) else {
                self.report(if installed {
                    Step::Found(what)
                } else {
                    Step::Missing(what)
                });
                continue;
            };
            let install = Install {
                instance,
                elf: elf.clone(),
                roles: vec![(role.as_bytes().to_vec(), OPERATOR_ROLE)],
            };
            self.keeper
                .nodes
                .install(self.keeper.home.agent, &install)?;
            self.report(Step::Done(what));
        }
        Ok(())
    }

    fn handle(&mut self) -> Result<Option<[u8; 32]>, KeeperError> {
        if let Some(handle) = self.held.handle {
            self.report(Step::Found(format!("the handle {}", hex::encode(handle))));
            return Ok(Some(handle));
        }
        if self.packages.is_none() {
            self.report(Step::Missing("the handle".into()));
            return Ok(None);
        }
        let handle = match self.founding.handle {
            Some(handle) => handle,
            None => {
                let mut drawn = [0; 32];
                getrandom::getrandom(&mut drawn)
                    .map_err(|error| KeeperError::Home(format!("no randomness: {error}")))?;
                drawn
            }
        };
        self.registrar("found", handle)?;
        self.report(Step::Done(format!("the handle {}", hex::encode(handle))));
        Ok(Some(handle))
    }

    /// The home's onions after: what its devices are told.
    fn onions(&mut self) -> Result<Vec<Onion>, KeeperError> {
        let wanted = &self.founding.onions;
        let held = self.held.onions.clone();
        let set = format!("the onion set, of {}", wanted.len());
        if pairs(&held) == pairs(wanted) {
            self.report(Step::Found(set));
            return Ok(held);
        }
        if held.is_empty() && self.packages.is_none() {
            self.report(Step::Missing(set));
            return Ok(held);
        }
        if !held.is_empty() && !self.asked() {
            self.report(Step::Differs(format!(
                "the onions: the home holds {}, the file another set of {}",
                held.len(),
                wanted.len()
            )));
            return Ok(held);
        }
        self.registrar("set_onions", wanted.clone())?;
        self.report(Step::Done(set));
        if !held.is_empty() {
            self.report(Step::Note(
                "the home's code changed: an app with the earlier one reaches the home only \
                 while an onion of that code is served"
                    .into(),
            ));
        }
        Ok(wanted.clone())
    }

    fn terms(&mut self) -> Result<(), KeeperError> {
        let wanted = Terms {
            instance: PERSONAL.0,
            policy: self.founding.policy,
        };
        let differences = match &self.held.terms {
            None if self.packages.is_none() => {
                self.report(Step::Missing("the policy configured".into()));
                return Ok(());
            }
            None => Vec::new(),
            Some(terms) => {
                let differences = policy_differences(&terms.policy, &wanted.policy);
                if differences.is_empty() {
                    self.report(Step::Found("the policy configured".into()));
                    return Ok(());
                }
                if !self.asked() {
                    for difference in differences {
                        self.report(Step::Differs(format!("the policy's {difference}")));
                    }
                    return Ok(());
                }
                differences
            }
        };
        let homes = self.keeper.home.homes;
        self.write::<(), HomesError>(homes, "configure", wanted)?;
        if differences.is_empty() {
            self.report(Step::Done("the policy configured".into()));
        }
        for difference in differences {
            self.report(Step::Done(format!(
                "the policy's {difference}, for the claims to come"
            )));
        }
        Ok(())
    }

    /// The pool filled where the home is being founded: a whole one's level
    /// goes down with each claim, and is `top_up`'s.
    fn pool(&mut self) -> Result<(), KeeperError> {
        let (keeper, size) = (self.keeper, self.founding.pool);
        if !self.held.homes && self.packages.is_none() {
            self.report(Step::Missing(format!("the pool, of {size} agents")));
            return Ok(());
        }
        let pooled = keeper.tally()?.pooled;
        if let Some(next) = keeper.query::<Option<u32>>("pooled", ())?
            && let Some(agent) = keeper.nodes.agent(AgentId(next))?
            && agent.replicas != keeper.replicas
        {
            self.report(Step::Note(format!(
                "the pool's agent {next} was made on the nodes {:?}: the file's {:?} are for \
                 the agents made from now on",
                agent.replicas, keeper.replicas
            )));
        }
        if pooled >= size {
            self.report(Step::Found(format!("the pool, of {pooled} agents")));
            return Ok(());
        }
        // A founding cut short at its pool never opened the claims.
        let opens = self.held.opening.is_none() && self.founding.opening.cap > 0;
        let personal = match self.packages {
            Some(packages) if !self.whole || (self.asked() && opens) => &packages.personal,
            _ => {
                self.report(Step::Note(format!(
                    "the pool holds {pooled} agents of the file's {size}: `top-up` fills it"
                )));
                return Ok(());
            }
        };
        // The role `stock` asks, seen to before agents are made for it.
        self.write::<u32, HomesError>(keeper.home.homes, "stock", Vec::<u32>::new())?;
        let after = keeper.top_up(size, personal, AT_ONCE)?;
        self.report(Step::Done(format!(
            "the pool filled from {pooled} agents to {after}"
        )));
        Ok(())
    }

    /// The claims opened, last. The chip answers claims that were closed as
    /// it does those never opened, so on a home that was whole they are
    /// opened only as asked; and terms it holds are changed only as asked.
    fn opening(&mut self) -> Result<(), KeeperError> {
        let wanted = self.founding.opening;
        let holds = match self.held.opening {
            Some(opening) => opening.to_string(),
            None => "closed".into(),
        };
        if holds == wanted.to_string() {
            self.report(Step::Found(format!("the claims: {wanted}")));
            return Ok(());
        }
        let kept = self.whole || self.held.opening.is_some();
        if self.packages.is_none() || (kept && !self.asked()) {
            self.report(Step::Differs(format!(
                "the claims: {holds} at the home, {wanted} in the file"
            )));
            return Ok(());
        }
        self.registrar("open", (wanted.difficulty, wanted.cap, wanted.period_ms))?;
        self.report(Step::Done(format!("the claims: {wanted}")));
        Ok(())
    }

    fn registrar(&mut self, name: &str, arguments: impl Encode) -> Result<(), KeeperError> {
        self.write::<(), CredentialError>(self.founding.credentials, name, arguments)
    }

    /// A call of the home's agent under its operator's role, which the
    /// operator key is granted, once, if the call is refused for want of it.
    /// No node tells a chip's role bytes or what a key was granted.
    fn write<T: Decode, E: Decode + Into<KeeperError>>(
        &mut self,
        at: InstanceId,
        name: &str,
        arguments: impl Encode,
    ) -> Result<T, KeeperError> {
        let (nodes, home) = (&self.keeper.nodes, self.keeper.home);
        let arguments = arguments.encode();
        let mut outcome = nodes.call(home.agent, at, name, &arguments)?;
        if unprivileged(&outcome) && !self.granted {
            // The other chip asked: an agent grants a key one byte, and
            // another than the one it takes would cost the key its role
            // there.
            if !self.taken {
                // Calls of the same role that write nothing: no agents
                // stocked, and a handle of zeros, always refused.
                let (other, name, nothing) = if at == home.homes {
                    (self.founding.credentials, "found", [0u8; 32].encode())
                } else {
                    (home.homes, "stock", Vec::<u32>::new().encode())
                };
                let asked = nodes.call(home.agent, other, name, &nothing)?;
                self.taken = !unprivileged(&asked);
            }
            if self.taken {
                return Err(KeeperError::Home(format!(
                    "{name}: the chip at instance {} of agent {} refuses the operator key the \
                     role the home's other chip takes: the two were installed with different \
                     bytes for their roles. Nothing was granted; install one again with the \
                     other's",
                    at.0, home.agent.0
                )));
            }
            let principal = nodes.principal();
            nodes.grant(home.agent, principal, OPERATOR_ROLE)?;
            self.granted = true;
            (self.report)(Step::Granted(format!(
                "the role {OPERATOR_ROLE} at agent {} to the operator key {}",
                home.agent.0,
                crate::key_hex(&principal)
            )));
            outcome = nodes.call(home.agent, at, name, &arguments)?;
        }
        if unprivileged(&outcome) {
            return Err(KeeperError::Home(format!(
                "{name}: the chip at instance {} of agent {} refuses the operator key under the \
                 role {OPERATOR_ROLE}: it was installed with another byte for its role. Install \
                 it again with its role as byte {OPERATOR_ROLE}",
                at.0, home.agent.0
            )));
        }
        self.taken = true;
        decoded::<T, E>(name, outcome)
    }
}
