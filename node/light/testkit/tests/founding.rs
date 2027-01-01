//! A home as its operator founds it (`vos_keeper`), over the shared doubles
//! (`vos_light_testkit`): from nothing, again, cut short, with other values
//! in its file and with its chips installed otherwise; and a device that
//! claims at it by its code.

use std::sync::Arc;

use vos_agent_abi::Encode as _;
use vos_agent_abi::ids::{AgentId, InstanceId};
use vos_agent_abi::result::Outcome;
use vos_homes::wire::Terms;
use vos_keeper::{Change, Founding, Keeper, KeeperError, Nodes as _, Step};
use vos_light::space::{ClaimRequest, KnownHome, Personal};
use vos_light_testkit::spaces::{CREDENTIALS, HOMES};
use vos_light_testkit::{Phone, Reach, World, artifacts, packages, policy};
use vos_personal::wire::{KitKind, PERSONAL};
use vos_wire::ingress::Install;

const HOME: [u8; 32] = [0x61; 32];

fn world() -> Arc<World> {
    World::new()
}

/// An operator's view of the home founded at `agent`.
struct Operated<'a> {
    world: &'a World,
    agent: AgentId,
    keeper: Keeper<&'a World>,
}

impl<'a> Operated<'a> {
    fn new(world: &'a World) -> Self {
        let agent = world.home_agent(HOME);
        Self {
            world,
            agent: AgentId(agent),
            keeper: world.keeper(agent),
        }
    }

    /// A founding, and its steps.
    fn found(
        &self,
        founding: &Founding,
        change: Change,
    ) -> (Result<KnownHome, KeeperError>, Vec<Step>) {
        let mut steps = Vec::new();
        let report = &mut |step| steps.push(step);
        let home = self.keeper.found(founding, packages(), change, report);
        (home, steps)
    }

    fn check(&self, founding: &Founding) -> (Option<KnownHome>, Vec<Step>) {
        let mut steps = Vec::new();
        let home = self.keeper.check(founding, &mut |step| steps.push(step));
        (home.unwrap(), steps)
    }

    /// The home's agent's whole state, and how many agents were made.
    fn held(&self) -> impl PartialEq + use<'a> {
        let mut state = self.world.state.lock().unwrap();
        // Made by its first use, a check say.
        state.spaces.agents.agent(self.agent);
        let home = state.spaces.agents.node(self.agent).state.clone();
        (home, state.records.len())
    }

    /// `run`, which writes nothing.
    #[track_caller]
    fn unwritten<T>(&self, run: impl FnOnce() -> T) -> T {
        let before = self.held();
        let ran = run();
        assert!(self.held() == before, "something was written");
        ran
    }

    /// The home's chips, installed with these role bytes.
    fn installed(&self, registrar: u8, operator: u8) {
        for (instance, elf, role, byte) in [
            (CREDENTIALS, &packages().credentials, "registrar", registrar),
            (HOMES, &packages().homes, "operator", operator),
        ] {
            let install = Install {
                instance,
                elf: elf.clone(),
                roles: vec![(role.as_bytes().to_vec(), byte)],
            };
            self.world.install(self.agent, &install).unwrap();
        }
    }
}

fn count(steps: &[Step], is: impl Fn(&Step) -> bool) -> usize {
    steps.iter().filter(|step| is(step)).count()
}

fn done(step: &Step) -> bool {
    matches!(step, Step::Done(_))
}

fn granted(step: &Step) -> bool {
    matches!(step, Step::Granted(_))
}

/// A home founded as its operator founds one, and a device that claims at
/// it knowing only the code the founding ends with. The same founding again
/// finds every step done and writes nothing. A founding that differs says
/// where, and changes what a home lets change when asked to; never its
/// handle, and never its instances.
#[test]
fn a_device_claims_by_the_code_of_a_home_founded_twice() {
    let world = world();
    let home = Operated::new(&world);
    let founding = world.founding(HOME, 2, 2);
    let (none, steps) = home.unwritten(|| home.check(&founding));
    assert!(none.is_none());
    assert!(steps.iter().all(Step::is_open), "{steps:?}");

    let (known, steps) = home.found(&founding, Change::Nothing);
    let code = known.unwrap().code().unwrap();
    assert_eq!(count(&steps, granted), 1, "{steps:?}");
    assert_eq!(count(&steps, done), steps.len() - 1, "{steps:?}");

    let there = |step: &Step| matches!(step, Step::Found(_));
    let (again, steps) = home.unwritten(|| home.found(&founding, Change::Nothing));
    assert_eq!(again.unwrap().code().unwrap(), code);
    assert!(steps.iter().all(there), "{steps:?}");
    let (checked, steps) = home.unwritten(|| home.check(&founding));
    assert_eq!(checked.unwrap().code().unwrap(), code);
    assert!(steps.iter().all(there), "{steps:?}");

    let mut other = founding.clone();
    other.onions.push(world.onion(3));
    other.opening.cap = 20;
    other.policy.inbox_items += 1;
    let (left, steps) = home.unwritten(|| home.found(&other, Change::Nothing));
    assert_eq!(left.unwrap().code().unwrap(), code);
    assert_eq!(count(&steps, Step::is_open), 3, "{steps:?}");
    let (_, steps) = home.unwritten(|| home.check(&other));
    assert_eq!(count(&steps, Step::is_open), 3, "{steps:?}");
    let (changed, steps) = home.found(&other, Change::Asked);
    assert_eq!(changed.unwrap().onions, other.onions);
    assert_eq!(count(&steps, done), 3, "{steps:?}");
    assert_eq!(count(&steps, Step::is_open), 0, "{steps:?}");
    assert!(home.check(&other).1.iter().all(there));
    let (restored, _) = home.found(&founding, Change::Asked);
    assert_eq!(restored.unwrap().code().unwrap(), code);

    let renamed = Founding {
        handle: Some([0x62; 32]),
        ..founding.clone()
    };
    let moved = Keeper::over(
        &*world,
        vos_keeper::Home {
            agent: home.agent,
            homes: InstanceId(HOMES.0 + 1),
            personal: PERSONAL,
        },
        vec![1],
    );
    for (keeper, founding) in [(&home.keeper, &renamed), (&moved, &founding)] {
        let mut steps = 0;
        let refused = home.unwritten(|| {
            keeper.found(founding, packages(), Change::EveryOnion, &mut |_| {
                steps += 1
            })
        });
        assert!(matches!(refused, Err(KeeperError::Home(_))), "{refused:?}");
        assert_eq!(steps, 0);
    }

    let (phone, store) = (Phone::new(0x11), tempfile::tempdir().unwrap());
    let host = Reach::new(&world, phone.source[0]);
    let device = Personal::open(store.path(), artifacts(), host).unwrap();
    device.set_wait(30_000);
    let claimed = device
        .claim(
            &phone,
            ClaimRequest {
                home: KnownHome::from_code(&code).unwrap(),
                kit: KitKind::SecurityKey,
                label: "by its code".into(),
            },
        )
        .unwrap();
    assert_eq!(claimed.device, 0);
    let counts = home.keeper.tally().unwrap();
    assert_eq!((counts.pooled, counts.assigned), (1, 1));

    // The agent claimed is a top-up's to make again, not a founding's.
    for change in [Change::Nothing, Change::Asked] {
        let (_, steps) = home.unwritten(|| home.found(&founding, change));
        assert_eq!(count(&steps, |step| matches!(step, Step::Note(_))), 1);
        assert_eq!(count(&steps, Step::is_open), 0, "{steps:?}");
    }
    let personal = &packages().personal;
    assert_eq!(home.keeper.top_up(2, personal, 1).unwrap(), 2);

    // Closed, as its file says: kept so, and opened again only when asked.
    let mut closed = founding.clone();
    closed.opening.cap = 0;
    assert_eq!(count(&home.found(&closed, Change::Asked).1, done), 1);
    let (_, steps) = home.unwritten(|| home.found(&closed, Change::Nothing));
    assert!(steps.iter().all(there), "{steps:?}");
    let (_, steps) = home.unwritten(|| home.found(&founding, Change::Nothing));
    assert_eq!(count(&steps, Step::is_open), 1, "{steps:?}");
    assert_eq!(count(&home.found(&founding, Change::Asked).1, done), 1);
}

/// A home nobody joined whose claims are closed reads as one whose founding
/// was cut short before it opened them: a founding says so, and finishes it
/// when asked, its pool first.
#[test]
fn a_founding_cut_short_before_the_claims_opened_is_finished_when_asked() {
    let world = world();
    for (pool, done_when_asked) in [(2, 1), (1, 2)] {
        let home = Operated::new(&world);
        let founding = world.founding(HOME, 2, 2);
        let mut cut = world.founding(HOME, 2, pool);
        cut.opening.cap = 0;
        home.found(&cut, Change::Nothing).0.unwrap();

        let (_, steps) = home.unwritten(|| home.found(&founding, Change::Nothing));
        assert_eq!(count(&steps, done), 0, "{steps:?}");
        let open: Vec<_> = steps.iter().filter(|step| step.is_open()).collect();
        assert!(
            matches!(&open[..], [Step::Differs(what)] if what.contains("closed at the home")),
            "{steps:?}"
        );
        let (_, steps) = home.found(&founding, Change::Asked);
        assert_eq!(count(&steps, done), done_when_asked, "{steps:?}");
        assert_eq!(home.keeper.tally().unwrap().pooled, 2);
        assert_eq!(count(&home.check(&founding).1, Step::is_open), 0);
    }
}

/// A set that keeps none of the home's onions, each with its SSH host key,
/// is refused unless it is asked for by name.
#[test]
fn a_homes_onions_are_all_replaced_only_when_asked_by_name() {
    let world = world();
    let home = Operated::new(&world);
    let founding = world.founding(HOME, 2, 0);
    home.found(&founding, Change::Nothing).0.unwrap();
    let mut rekeyed = founding.clone();
    rekeyed.onions[0].ssh_host_key[0] ^= 1;
    for other in [world.founding(HOME, 3, 0), rekeyed] {
        let (refused, steps) = home.unwritten(|| home.found(&other, Change::Asked));
        assert!(
            matches!(&refused, Err(KeeperError::Home(why)) if why.contains("--replace-every-onion")),
            "{refused:?}"
        );
        assert!(steps.is_empty(), "{steps:?}");
        let (replaced, _) = home.found(&other, Change::EveryOnion);
        assert_eq!(replaced.unwrap().onions, other.onions);
        home.found(&founding, Change::EveryOnion).0.unwrap();
    }
}

/// The operator key is granted its role where a founding finds it missing;
/// never where the home's two chips take different ones, and a chip that
/// takes another is named.
#[test]
fn a_founding_grants_the_operator_its_role_and_no_chip_another() {
    let world = world();
    let founding = world.founding(HOME, 2, 1);

    let home = Operated::new(&world);
    home.installed(1, 1);
    let personal = &packages().personal;
    let agents = || world.state.lock().unwrap().records.len();
    let before = agents();
    let refused = home.keeper.top_up(1, personal, 1);
    assert_eq!(agents(), before, "an agent was made for no pool");
    let Err(KeeperError::Role { agent, .. }) = &refused else {
        panic!("{refused:?}")
    };
    assert_eq!(*agent, home.agent);
    let why = refused.unwrap_err().to_string();
    assert!(why.contains("vos role --data"), "{why}");
    let (founded, steps) = home.found(&founding, Change::Nothing);
    founded.unwrap();
    assert_eq!(count(&steps, granted), 1, "{steps:?}");

    for (registrar, operator) in [(1, 2), (2, 1)] {
        let home = Operated::new(&world);
        home.installed(registrar, operator);
        let caller = (&*world).principal();
        (&*world).grant(home.agent, caller, 2).unwrap();
        let (refused, steps) = home.found(&founding, Change::Nothing);
        let why = refused.unwrap_err().to_string();
        assert!(why.contains("Nothing was granted"), "{why}");
        assert_eq!(count(&steps, granted), 0, "{steps:?}");
    }

    let home = Operated::new(&world);
    home.installed(2, 2);
    let (refused, steps) = home.found(&founding, Change::Nothing);
    let why = refused.unwrap_err().to_string();
    assert!(why.contains("another byte for its role"), "{why}");
    assert_eq!(count(&steps, granted), 1, "{steps:?}");
}

/// A space founded and opened by hand, `Homes` installed there since, is
/// made a home: its claims stay on the terms they were opened on, and its
/// registrar's role stays the operator key's.
#[test]
fn an_open_space_made_a_home_keeps_its_claims_and_its_registrar() {
    let world = world();
    let founding = world.founding(HOME, 2, 1);
    for role in [1, 2] {
        let home = Operated::new(&world);
        home.installed(role, 1);
        let nodes = &*world;
        nodes.grant(home.agent, nodes.principal(), role).unwrap();
        let registrar = |name: &str, arguments: Vec<u8>| {
            let ran = nodes.call(home.agent, CREDENTIALS, name, &arguments);
            assert!(matches!(ran, Ok(Outcome::Done(_))), "{name}: {ran:?}");
        };
        registrar("found", HOME.encode());
        registrar("set_onions", founding.onions.encode());
        registrar("open", (4u8, 7u32, 1_000u64).encode());

        let (made, steps) = home.found(&founding, Change::Nothing);
        assert_eq!(count(&steps, granted), 0, "{steps:?}");
        if role == 1 {
            made.unwrap();
            let differs: Vec<_> = steps.iter().filter(|step| step.is_open()).collect();
            assert!(
                matches!(&differs[..], [Step::Differs(what)] if what.contains("7 claims")),
                "{steps:?}"
            );
        } else {
            let why = made.unwrap_err().to_string();
            assert!(why.contains("Nothing was granted"), "{why}");
        }
        registrar("open", (4u8, 7u32, 1_000u64).encode());
    }
}

/// A pool whose `Personal` is where no device looks is not added to.
#[test]
fn a_pool_with_personal_elsewhere_is_refused() {
    let world = world();
    let home = Operated::new(&world);
    let elsewhere = InstanceId(PERSONAL.0 + 1);
    home.found(&world.founding(HOME, 2, 1), Change::Nothing)
        .0
        .unwrap();
    let personal = &packages().personal;
    let refused = |keeper: &Keeper<&World>| {
        home.unwritten(|| {
            for refused in [
                keeper.top_up(2, personal, 1).map(|_| ()),
                keeper.finish(&[], personal).map(|_| ()),
                keeper.upgrade(personal, 1).map(|_| ()),
            ] {
                assert!(matches!(refused, Err(KeeperError::Home(_))), "{refused:?}");
            }
        });
    };
    let at = vos_keeper::Home {
        agent: home.agent,
        homes: HOMES,
        personal: elsewhere,
    };
    refused(&Keeper::over(&*world, at, vec![1]));
    let terms = Terms {
        instance: elsewhere.0,
        policy: policy(),
    };
    let configured = (&*world).call(home.agent, HOMES, "configure", &terms.encode());
    assert!(matches!(configured, Ok(Outcome::Done(_))), "{configured:?}");
    refused(&home.keeper);
}
