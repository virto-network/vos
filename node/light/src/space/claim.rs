//! The claim of a personal agent at a home-only space, and a move home: a
//! leave and a claim at the new home.

use std::time::{Duration, Instant};
use vos_chip::context::{Never, QueryMethod};

use vos_agent_abi::Decode;
use vos_agent_abi::result::Outcome;
use vos_credentials::wire::{CredentialError, Open};
use vos_homes::msg as homes;
use vos_homes::wire::HomesError;
use vos_personal::wire::{Body, Entry, KitKind};

use super::link::Signer;
use super::prompts::{new_kit, secret};
use super::stop::{Stop, Stops};
use super::{
    ClaimRequest, Claimed, EXPIRY_MS, Error, Host, KnownHome, Locked, PERSONAL, POLL, Personal,
    Prompts, Proof, To, failed, store_failed,
};
use crate::home::{self, Claim, Home};
use crate::route::Purpose;
use crate::{AuthWitness, Call, Digest, TreeKeeper, wire};
use vos_wire::defaults::ROOT_GRACE_MS;

/// The open claim's work, on this many threads.
const WORK_THREADS: usize = 2;
/// The most work a claim does for a home's open claim, in bits: `2^28`
/// hashes on average, and three times that for one claim in twenty. The
/// difficulty is the home's word and the battery this device's, so the
/// bound is against a home that asks without measure, not what a home
/// should ask. One that asks more is refused ([`Error::TooMuchWork`]) with
/// nothing done. An app may bear less ([`Settings::max_work`]), never more.
///
/// [`Settings::max_work`]: super::Settings::max_work
pub const MAX_WORK: u8 = 28;
/// The kits a claim shows before it gives up on a home that keeps
/// refusing it after each was shown.
const KITS: usize = 3;
/// The longest drawn pause before each of the reads a claim makes while
/// its kit is written down.
const AHEAD_GAP: Duration = Duration::from_secs(4);
/// How long a claim counts on a reading of the node's clock, moved on by
/// the monotonic clock: a proof's expiry or a feed query's set from it.
const READING_LIFE: Duration = Duration::from_secs(300);
/// The most the device's clock may move apart from its monotonic clock
/// while a reading is counted on: past it the clock was set, or the
/// device slept, and the node's clock is read again.
const READING_STEP_MS: u64 = 2_000;

/// The node's time as one purpose's connection read it: the node's, the
/// device's and the monotonic clock's then.
#[derive(Clone, Copy)]
struct Reading {
    node: u64,
    wall: u64,
    at: Instant,
}

impl Reading {
    /// The node's time now, `wall` the device's clock: the reading moved on
    /// by the monotonic clock, none past `life` or once the device's clock
    /// moved apart from the monotonic one.
    fn now(&self, wall: u64, life: Duration) -> Option<u64> {
        let elapsed = self.at.elapsed();
        if elapsed >= life {
            return None;
        }
        let elapsed_ms = elapsed.as_millis() as u64;
        let moved = wall as i64 - self.wall as i64;
        if moved.abs_diff(elapsed_ms as i64) > READING_STEP_MS {
            return None;
        }
        Some(self.node + elapsed_ms)
    }
}

/// What a claim did while its kit was written down.
struct Ahead {
    /// The open claim's call, made or refused.
    open: Result<(), Error>,
    /// The tree as the feed read it, and the feed's reading of the node's
    /// time.
    tree: Option<(TreeKeeper, Reading)>,
    /// The fetch's reading of the node's time: the proof's expiry's.
    clock: Option<Reading>,
}

/// What a kit says while no claim holds the words shown before it: declined,
/// refused by the home, or on the screen as the app stopped.
const SHOWN: &str = "The words shown before, for a backup that was not kept, are void: write \
    these new ones.";

/// What the kit shown before a new one says: the home refused the backup
/// for `why`, so its words are void.
fn voided(why: &str) -> String {
    format!(
        "The home refused the backup ({why}): the words shown before are void; write these new \
         ones."
    )
}
/// What a registrar answered an open claim's call.
enum Opened {
    Made,
    /// The member was enrolled before.
    Enrolled,
    Refused(String),
}

/// The pages of a home's feed one read of its tree follows: a claim looks
/// at its deadline between two reads, so each is a short one.
const FEED_PAGES: usize = 64;

impl<H: Host> Personal<H> {
    /// `Homes`' answer at `home` to the query `message`.
    pub(super) fn homes_query<M>(
        &self,
        stop: &Stop,
        home: &Home,
        message: &M,
    ) -> Result<M::Reply, Error>
    where
        M: QueryMethod<Chip = vos_homes::Homes, Error = Never>,
    {
        self.home_query(stop, home, Purpose::Personal, home.homes.0, message)
    }

    /// The answer to the query `message`, by a key drawn for it alone, of
    /// its chip's `instance` at the home's agent.
    fn home_query<M: QueryMethod<Error = Never>>(
        &self,
        stop: &Stop,
        home: &Home,
        purpose: Purpose,
        instance: u32,
        message: &M,
    ) -> Result<M::Reply, Error> {
        let now = self.time(stop, To::Home(home.handle), purpose)?;
        let request = wire::query_request(
            home.agent,
            &home.identity,
            instance,
            M::ID,
            message.encode(),
            now + wire::QUERY_MS,
        )
        .map_err(failed)?;
        wire::query_answer(&self.ask(stop, To::Home(home.handle), purpose, &request)?)
            .map_err(failed)
    }

    /// The identity of `agent`, from its record, as the home's node says.
    pub(super) fn identity(&self, stop: &Stop, home: &Home, agent: u32) -> Result<[u8; 32], Error> {
        let answer = self.ask(
            stop,
            To::Home(home.handle),
            Purpose::Personal,
            &wire::agent_request(agent),
        )?;
        wire::agent_answer(&answer)
            .map_err(failed)?
            .ok_or(Error::UnknownAgent)
    }

    /// The open claim of `member` at `home`: its terms, then its work and
    /// its call ([`Personal::claim_open`]).
    fn open_claim(&self, stop: &Stop, home: &Home, member: &[u8; 32]) -> Result<(), Error> {
        let terms = self.opening(stop, home)?;
        self.claim_open(stop, home, member, &terms)
    }

    /// The terms of the open claim the registrar at `home` serves, its work
    /// no more than this opening bears ([`Settings::max_work`]): asked before a kit is shown or a space
    /// left, so a home that asks more costs neither.
    ///
    /// [`Settings::max_work`]: super::Settings::max_work
    fn opening(&self, stop: &Stop, home: &Home) -> Result<Open, Error> {
        let opening = vos_credentials::msg::Opening {};
        self.home_query(stop, home, Purpose::Member, home.credentials.0, &opening)?
            .ok_or(Error::NoOpenClaim)
            .and_then(|terms| match terms.difficulty {
                difficulty if difficulty > self.max_work => Err(Error::TooMuchWork { difficulty }),
                _ => Ok(terms),
            })
    }

    /// The open claim of `member` at `home` for `terms`: its work, a call
    /// in a session of its own. A member already there is done.
    fn claim_open(
        &self,
        stop: &Stop,
        home: &Home,
        member: &[u8; 32],
        terms: &Open,
    ) -> Result<(), Error> {
        let nonce = home::work_while(
            &home.handle,
            member,
            &terms.salt,
            terms.difficulty,
            WORK_THREADS,
            &|| !stop.is_stopped(),
        )
        .ok_or(Error::Stopped)?;
        match self.open_call(stop, home, member, nonce)? {
            Opened::Made | Opened::Enrolled => Ok(()),
            Opened::Refused(why) => Err(Error::OpenClaimRefused(why)),
        }
    }

    /// Whether the registrar at `home` enrolled `member` before. An open claim
    /// with no work done tells: the registrar looks at that first, then at the
    /// claims left, then at the work.
    fn member_at(&self, stop: &Stop, home: &Home, member: &[u8; 32]) -> Result<bool, Error> {
        let opened = self.open_call(stop, home, member, 0)?;
        Ok(!matches!(opened, Opened::Refused(_)))
    }

    /// The open claim's call of `member` at `home`, its work's answer `nonce`.
    fn open_call(
        &self,
        stop: &Stop,
        home: &Home,
        member: &[u8; 32],
        nonce: u64,
    ) -> Result<Opened, Error> {
        let now = self.time(stop, To::Home(home.handle), Purpose::Member)?;
        let request = home::open_claim(home, member, nonce, now).map_err(failed)?;
        let outcome =
            wire::outcome(&self.ask(stop, To::Home(home.handle), Purpose::Member, &request)?)
                .map_err(failed)?;
        Ok(match &outcome {
            Outcome::Done(_) => Opened::Made,
            Outcome::Failed { detail, .. }
                if CredentialError::decode_exact(detail) == Some(CredentialError::Enrolled) =>
            {
                Opened::Enrolled
            }
            other => Opened::Refused(format!("{other:?}")),
        })
    }

    /// What a claim does while its kit is written down, one at a time,
    /// each after a drawn pause while the user still writes (as a
    /// session's spares are built): the open claim of `member` for
    /// `terms`; the home's tree read from its feed; the node's time read
    /// on a fetch of its own, the proof's expiry's; and the connection
    /// the proof goes on opened ahead. Nothing after a refused open claim,
    /// nor once `stop` is told: the flow's, or the kit declined.
    fn behind_the_kit(
        &self,
        stop: &Stop,
        home: &Home,
        member: &[u8; 32],
        terms: &Open,
        written: &Stop,
    ) -> Ahead {
        let mut ahead = Ahead {
            open: self.claim_open(stop, home, member, terms),
            tree: None,
            clock: None,
        };
        // Cut short once the kit is written down: from then on the claim
        // waits for each step.
        let (either, mut draw) = (stop.or(written), [0; 8]);
        let mut pause = || {
            let _ = getrandom::getrandom(&mut draw);
            let gap = AHEAD_GAP.as_millis() as u64;
            let drawn = u64::from_le_bytes(draw) % gap.max(1);
            if !written.is_stopped() {
                either.wait(Duration::from_millis(drawn));
            }
            stop.is_stopped()
        };
        if ahead.open.is_err() || pause() {
            return ahead;
        }
        if let Some(digest) = Digest::from_bytes(member) {
            let mut keeper = TreeKeeper::new(digest);
            let mut feed = None;
            if self.read_tree(stop, home, &mut keeper, &mut feed).is_ok() {
                ahead.tree = feed.map(|feed| (keeper, feed));
            }
        }
        if pause() {
            return ahead;
        }
        ahead.clock = self.reading(stop, home, Purpose::Fetch).ok();
        if !pause() {
            self.host
                .prepare(&To::Home(home.handle).routes(), Purpose::Proven);
        }
        ahead
    }

    /// The node's time at `home` read now under `purpose`.
    fn reading(&self, stop: &Stop, home: &Home, purpose: Purpose) -> Result<Reading, Error> {
        let node = self.time(stop, To::Home(home.handle), purpose)?;
        Ok(Reading {
            node,
            wall: self.host.now(),
            at: Instant::now(),
        })
    }

    /// `member`'s path at a root of `home`'s tree: the one `tree` read
    /// while the kit was written down, while that root's grace lasts
    /// (`ROOT_GRACE_MS` from any later root's time, so half of it from the
    /// reading on is safe); else the feed read on from there, under the
    /// feed's own reading of the node's time, until it holds the member's
    /// leaf.
    fn witness_after(
        &self,
        stop: &Stop,
        home: &Home,
        member: &[u8; 32],
        tree: Option<(TreeKeeper, Reading)>,
    ) -> Result<AuthWitness, Error> {
        let (mut keeper, mut feed) = match tree {
            Some((keeper, feed)) => (keeper, Some(feed)),
            None => {
                let member =
                    Digest::from_bytes(member).ok_or_else(|| failed("the member is no digest"))?;
                (TreeKeeper::new(member), None)
            }
        };
        let grace = Duration::from_millis(ROOT_GRACE_MS / 2);
        if let (Some(witness), Some(feed)) = (keeper.witness(), feed)
            && feed.at.elapsed() < grace
        {
            return Ok(witness);
        }
        let until = Instant::now() + self.wait();
        loop {
            self.read_tree(stop, home, &mut keeper, &mut feed)?;
            if let Some(witness) = keeper.witness() {
                return Ok(witness);
            }
            if Instant::now() > until {
                return Err(Error::NoLeaf);
            }
            stop.sleep(POLL)?;
        }
    }

    /// `home`'s tree read into `keeper` from the credential chip's feed,
    /// page by page, each query's expiry from `feed`, the feed's own
    /// reading of the node's time, while it lasts, else from one read now.
    fn read_tree(
        &self,
        stop: &Stop,
        home: &Home,
        keeper: &mut TreeKeeper,
        feed: &mut Option<Reading>,
    ) -> Result<(), Error> {
        for _ in 0..FEED_PAGES {
            let now = match feed.and_then(|feed| feed.now(self.host.now(), READING_LIFE)) {
                Some(now) => now,
                None => {
                    let reading = self.reading(stop, home, Purpose::Feed)?;
                    *feed = Some(reading);
                    reading.node
                }
            };
            let query = keeper.request(&home.registrar(), now).map_err(failed)?;
            let answer = self.ask(stop, To::Home(home.handle), Purpose::Feed, &query)?;
            let read = keeper.ingest(&answer, self.host.now()).map_err(failed)?;
            if !read.more {
                break;
            }
        }
        Ok(())
    }

    /// `call`, a claim, proved in the scope "home" with `secret` and sent as a
    /// proven call: the agent `Homes` answers.
    fn prove_home(
        &self,
        stop: &Stop,
        home: &Home,
        secret: Box<crate::DeviceSecret>,
        witness: AuthWitness,
        call: Call,
    ) -> Result<Result<u32, HomesError>, Error> {
        let proof = Proof::Home {
            secret,
            witness: Box::new(witness),
            call,
        };
        let request = self.host.prove(proof, stop)?;
        let outcome = self.proven(stop, To::Home(home.handle), &request)?;
        wire::answer(&outcome).map_err(|_| failed(format!("`Homes` answered {outcome:?}")))
    }

    /// The proven call `request` sent `to` a home or a space: the outcome
    /// it ran to.
    pub(super) fn proven(&self, stop: &Stop, to: To, request: &[u8]) -> Result<Outcome, Error> {
        let answer = self.ask(stop, to, Purpose::Proven, request)?;
        if wire::format_refused(&answer) {
            return Err(Error::Update);
        }
        match wire::credentialed_answer(&answer).map_err(failed)? {
            wire::Answer::Ran { outcome, .. } => Ok(outcome),
            other => Err(Error::Rejected(format!("{other:?}"))),
        }
    }

    /// The agent's log once it holds the assignment, read by the sync key.
    fn assigned(
        &self,
        held: &mut Locked,
        kept: &KnownHome,
        agent: (u32, [u8; 32]),
    ) -> Result<Vec<(u64, Entry)>, Error> {
        let key = held.light.sync_key().clone();
        let mut sync = Signer::new(key.verifying_key().to_bytes());
        let stop = &held.stop.clone();
        let until = std::time::Instant::now() + self.wait();
        loop {
            let mut link = self.link(stop, kept, Purpose::Personal, agent, &key, &mut sync);
            if let Ok(entries) = super::logged(&mut link, 0)
                && entries
                    .iter()
                    .any(|(_, entry)| matches!(entry.body, Body::Assigned { .. }))
            {
                held.sync = sync;
                return Ok(entries);
            }
            if std::time::Instant::now() > until {
                return Err(Error::NotTakenYet);
            }
            stop.sleep(POLL)?;
        }
    }

    /// The pooled agent `Homes` at `home` names, and its identity.
    fn pooled(&self, stop: &Stop, home: &Home) -> Result<(u32, [u8; 32]), Error> {
        let pooled = self.homes_query(stop, home, &homes::Pooled {})?;
        let agent = pooled.ok_or(Error::NoAgentToGive)?;
        Ok((agent, self.identity(stop, home, agent)?))
    }

    /// Refused while `home` holds an agent under `nullifier`, unless it is
    /// `mine`, the one of this device's claim held here: another is a claim
    /// or a space this device no longer holds, and the home gives no second
    /// one under it. Asked before a kit is shown or a space left.
    fn holds_no_other(
        &self,
        stop: &Stop,
        home: &Home,
        nullifier: &[u8; 32],
        mine: Option<u32>,
    ) -> Result<(), Error> {
        let nullifier = *nullifier;
        match self.homes_query(stop, home, &homes::Agent { nullifier })? {
            Some(agent) if Some(agent) != mine => Err(Error::HoldsAgentThere),
            _ => Ok(()),
        }
    }

    /// Refused `Spent` while `nullifier`'s device left or was removed at
    /// `home` within its removal delay: asked before a kit is shown or a
    /// space left for a claim the home would refuse.
    fn unspent(&self, stop: &Stop, home: &Home, nullifier: &[u8; 32]) -> Result<(), Error> {
        let nullifier = *nullifier;
        match self.homes_query(stop, home, &homes::Spent { nullifier })? {
            Some(lapse) if lapse > self.time(stop, To::Home(home.handle), Purpose::Personal)? => {
                Err(Error::HomeRefused(HomesError::Spent))
            }
            _ => Ok(()),
        }
    }

    /// A personal agent at a home-only space, with a kit of the kind asked.
    /// The device's open claim first (its own work, a session of its own),
    /// then the claim of the agent `Homes` names, sealed to its identity,
    /// proved in the scope "home"; held until the agent's log shows it, so
    /// a retry sends the same claim. Before a kit is shown, a home that holds
    /// an agent of this device already, of a space it holds no more, is
    /// [`Error::HoldsAgentThere`].
    pub fn claim(&self, prompts: &dyn Prompts, request: ClaimRequest) -> Result<Claimed, Error> {
        let stop = self.stops.begin();
        self.flow(prompts, &stop, |prompts| {
            self.claiming(&mut *self.hold(&stop)?, prompts, request, None)
        })
    }

    /// The claim of `request`, with the device's secret at its home if
    /// derived already (`ready`).
    fn claiming(
        &self,
        held: &mut Locked,
        prompts: &dyn Prompts,
        request: ClaimRequest,
        ready: Option<Box<crate::DeviceSecret>>,
    ) -> Result<Claimed, Error> {
        if held.group.is_some() {
            return Err(Error::AlreadyHeld);
        }
        let stop = &held.stop.clone();
        let kept = request.home.clone();
        let pending = Claim::pending(held.light.store()).map_err(failed)?;
        if pending.is_none() && home::holds_archive(held.light.store()).map_err(failed)? {
            return Err(Error::HoldsKeys);
        }
        if pending.is_some()
            && let Some(at) = &held.state.home
            && at.home.handle != kept.home.handle
        {
            return Err(Error::ClaimElsewhere {
                home: at.home.handle,
            });
        }
        self.pin(&kept);
        let home = kept.home.clone();
        let secret = match ready {
            Some(secret) => secret,
            None => {
                let source = self.source(prompts, held)?;
                secret(prompts, &source, &home.handle)?
            }
        };
        let member = crate::member(&secret).to_bytes();
        let mut derived = Some(secret);
        // Why the kit shown last is void, if no claim holds it.
        let mut void: Option<String> = held.state.kit_shown.then(|| SHOWN.to_owned());
        let mut kits = 0;
        prompts.stage(super::Stage::Reaching);
        let (agent, claim) = loop {
            let secret = match derived.take() {
                Some(secret) => secret,
                None => {
                    let source = self.source(prompts, held)?;
                    super::prompts::secret(prompts, &source, &home.handle)?
                }
            };
            let (claim, ahead) = match Claim::pending(held.light.store()).map_err(failed)? {
                Some(claim) => {
                    let (nullifier, mine) = (home.nullifier(&secret), claim.agent().0);
                    self.holds_no_other(stop, &home, &nullifier, Some(mine))?;
                    self.open_claim(stop, &home, &member)?;
                    (claim, None)
                }
                None => {
                    kits += 1;
                    match self.kit_and_open(
                        held,
                        prompts,
                        &request,
                        &secret,
                        &member,
                        void.as_deref(),
                    ) {
                        Ok((claim, ahead)) => (claim, Some(ahead)),
                        // Once: a refusal of the member's own claim that
                        // stands is no kit's to cure.
                        Err(Error::OpenClaimRefused(why)) if kits == 1 => {
                            let refused = Error::OpenClaimRefused(why.clone());
                            if !prompts.another_kit(&refused) {
                                return Err(refused);
                            }
                            void = Some(voided(&why));
                            derived = Some(secret);
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                }
            };
            let agent = claim.agent();
            let (tree, clock) = ahead.map_or((None, None), |ahead| (ahead.tree, ahead.clock));
            prompts.stage(super::Stage::Proving);
            let witness = self.witness_after(stop, &home, &member, tree)?;
            // The proof's expiry from the fetch's reading while it lasts.
            let now = match clock.and_then(|clock| clock.now(self.host.now(), READING_LIFE)) {
                Some(now) => now,
                None => self.time(stop, To::Home(home.handle), Purpose::Fetch)?,
            };
            let call = claim.call(&home, now + EXPIRY_MS).map_err(failed)?;
            match self.prove_home(stop, &home, secret, witness, call)? {
                Ok(_) | Err(HomesError::Claimed) => break (agent, claim),
                Err(error) => {
                    let mut next = held.state.clone();
                    (next.home, next.agent) = (None, None);
                    next.kit_shown = true;
                    claim
                        .abandon(held.light.store(), next.rows())
                        .map_err(store_failed)?;
                    self.adopt(held, next);
                    // Only an agent taken meanwhile, or a kit key another
                    // agent holds, is cured by a new agent and a new kit.
                    let cured = matches!(error, HomesError::Taken | HomesError::KitTaken);
                    let refused = Error::HomeRefused(error);
                    if kits == 0 || kits >= KITS || !cured || !prompts.another_kit(&refused) {
                        return Err(refused);
                    }
                    // Shown this time: the home refused it, so new words.
                    self.pin(&kept);
                    void = Some(voided(match error {
                        HomesError::Taken => "the agent it was sealed to was taken meanwhile",
                        _ => "its kit's key is another's",
                    }));
                }
            }
        };
        let kept = held.state.home.clone().unwrap_or(kept);
        prompts.stage(super::Stage::WritingKit);
        let entries = self.assigned(held, &kept, agent)?;
        let group = claim
            .claimed(held.light.store(), PERSONAL, &entries, self.host.now())
            .map_err(failed)?;
        let device = group.id().unwrap_or(0);
        held.group = Some(group);
        self.book(&held.light, device);
        self.say(held);
        prompts.stage(super::Stage::Joining);
        self.follow(held)?;
        Ok(Claimed {
            agent: agent.0,
            device,
        })
    }

    /// The claim's first part at `home` with a new kit: whether the home
    /// holds an agent of this device already, the open claim's terms and an
    /// agent to give asked first, then the kit shown while
    /// the open claim's work and call run behind it, with the reads the
    /// proof takes ([`Personal::behind_the_kit`]); the claim held in the
    /// store once the kit is shown, so a retry after a lost answer sends
    /// the same one. An open claim the home refused once the kit was
    /// shown abandons it ([`Error::OpenClaimRefused`]: the words are
    /// void); one unreached leaves the claim held, its kit the one shown.
    fn kit_and_open(
        &self,
        held: &mut Locked,
        prompts: &dyn Prompts,
        request: &ClaimRequest,
        secret: &crate::DeviceSecret,
        member: &[u8; 32],
        void: Option<&str>,
    ) -> Result<(Claim, Ahead), Error> {
        let stop = &held.stop.clone();
        let kept = &request.home;
        let home = &kept.home;
        let terms = self.opening(stop, home)?;
        if terms.left == 0 && !self.member_at(stop, home, member)? {
            return Err(Error::NoClaimLeft);
        }
        let agent = self.pooled(stop, home)?;
        let nullifier = home.nullifier(secret);
        self.holds_no_other(stop, home, &nullifier, None)?;
        self.unspent(stop, home, &nullifier)?;
        let label = held.sealed_label(&request.label)?;
        let device = self.device(held, prompts, home, secret, label)?;
        // Kept before the words are shown, and until a claim holds the kit:
        // ended otherwise, by a kill too, the next kit says they are void.
        let marked = held.state.kit_shown;
        held.state.kit_shown = true;
        self.keep(&held.light, &held.state)?;
        let (written, declined) = (Stops::new(), Stops::new());
        let shown = written.begin();
        let behind = stop.or(&declined.begin());
        let (kit, claim, ahead) = std::thread::scope(|scope| {
            let behind = scope.spawn(|| self.behind_the_kit(&behind, home, member, &terms, &shown));
            prompts.stage(super::Stage::Words);
            let kit = new_kit(prompts, request.kit, kept, void);
            prompts.stage(super::Stage::Reaching);
            // The claim held the moment the words are written down, before
            // the work and the reads behind them end: a kill after leaves
            // the claim with the kit the user holds.
            // Adopted there and then: the store holds it, and the status
            // says so while the work goes on.
            let claim = kit.as_ref().ok().map(|kit| {
                let mut next = held.state.clone();
                next.home = Some(kept.clone());
                next.agent = Some(agent);
                next.label = request.label.clone();
                next.kit_shown = false;
                let claim = Claim::prepare(
                    held.light.store(),
                    device.clone(),
                    vec![kit.key()],
                    agent.0,
                    agent.1,
                    next.rows(),
                )
                .map_err(store_failed)?;
                self.adopt(held, next);
                Ok(claim)
            });
            // Declined, the work and the reads behind it end at once.
            if kit.is_err() {
                declined.stop();
            }
            written.stop();
            (kit, claim, behind.join())
        });
        let unshown = match &kit {
            Err(Error::KitNotWritten) => !prompts.kit_seen(),
            kit => kit.is_err(),
        };
        let error = match (kit, claim) {
            (Ok(_), Some(Ok(claim))) => {
                let ahead = ahead.map_err(|_| failed("the claim's reads stopped"))?;
                return self.claim_held(held, kept, claim, ahead);
            }
            (Err(error), _) => error,
            (Ok(_), Some(Err(error))) => error,
            (Ok(_), None) => unreachable!("a kit written down is held"),
        };
        // The user saw nothing: the mark as it was, the flow's own error
        // answered even when writing it fails.
        if unshown {
            held.state.kit_shown = marked;
            let _ = self.keep(&held.light, &held.state);
        }
        Err(error)
    }

    /// The claim `kit_and_open` held, its open claim as `ahead` made it:
    /// refused once the kit was shown, the claim abandoned and its words
    /// void.
    fn claim_held(
        &self,
        held: &mut Locked,
        kept: &KnownHome,
        claim: Claim,
        ahead: Ahead,
    ) -> Result<(Claim, Ahead), Error> {
        let mut ahead = ahead;
        match std::mem::replace(&mut ahead.open, Ok(())) {
            Ok(()) => Ok((claim, ahead)),
            Err(Error::OpenClaimRefused(why)) => {
                let mut next = held.state.clone();
                (next.home, next.agent) = (None, None);
                next.kit_shown = true;
                claim
                    .abandon(held.light.store(), next.rows())
                    .map_err(store_failed)?;
                self.adopt(held, next);
                self.pin(kept);
                Err(Error::OpenClaimRefused(why))
            }
            Err(error) => Err(error),
        }
    }

    /// The personal space moved to another home with a new kit of `kit`,
    /// carrying nothing but the device's label: once that home answers with
    /// an agent to give, this device leaves the space it holds, with no call
    /// to its old home ([`Personal::forget`]), and claims an agent there with
    /// a new kit, as a first claim does; each other device leaves, through the
    /// old home, and pairs again from this one. Called again after a claim cut short, it
    /// finishes that claim.
    pub fn move_home(
        &self,
        prompts: &dyn Prompts,
        home: KnownHome,
        kit: KitKind,
    ) -> Result<Claimed, Error> {
        let stop = &self.stops.begin();
        self.flow(prompts, stop, |prompts| {
            self.moving(&mut *self.hold(stop)?, prompts, home, kit)
        })
    }

    fn moving(
        &self,
        held: &mut Locked,
        prompts: &dyn Prompts,
        home: KnownHome,
        kit: KitKind,
    ) -> Result<Claimed, Error> {
        let stop = &held.stop.clone();
        // The label outlives a leave: with neither, it never held a space.
        if held.group.is_none() && held.state.label.is_empty() {
            return Err(Error::NoSpace);
        }
        let request = ClaimRequest {
            home,
            kit,
            label: held.state.label.clone(),
        };
        let kept = request.home.clone();
        if held.group.is_some()
            && held
                .state
                .home
                .as_ref()
                .is_some_and(|at| at.home.handle == kept.home.handle)
        {
            return Err(Error::AtThatHome);
        }
        let store = held.light.store();
        let holds = held.group.is_some()
            || home::holds_archive(store).map_err(failed)?
            || held.state.restoring.is_some();
        let mut ready = None;
        if holds && Claim::pending(store).map_err(failed)?.is_none() {
            // Everything the new home could refuse is asked before the
            // leave, which cannot be undone: its open claim, an agent to
            // give, and no agent under this device's nullifier there.
            self.pin(&kept);
            let home = &kept.home;
            let source = self.source(prompts, held)?;
            let secret = secret(prompts, &source, &home.handle)?;
            self.open_claim(stop, home, &crate::member(&secret).to_bytes())?;
            self.pooled(stop, home)?;
            let nullifier = home.nullifier(&secret);
            self.holds_no_other(stop, home, &nullifier, None)?;
            self.unspent(stop, home, &nullifier)?;
            stop.check()?;
            self.let_go(held)?;
            ready = Some(secret);
        }
        self.claiming(held, prompts, request, ready)
    }
}
