// SPDX-FileCopyrightText: 2026 Virto
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The client's prompts, as the personal space's flows ask them: the kit's
//! forms, an approval's and a pairing's, and each key's use.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use s4_credential_contract::KeyAnswer;
use vos_light::space::{self, AdminKey, Approval, Card, Error};
use zeroize::{Zeroize as _, Zeroizing};

use super::sitting::{Entered, Kit, Sitting};
use super::{Refused, Why, stage};
use crate::node::Prompts;
use crate::source::{Kind, Reference};
use crate::{Answer, Field, Form};

/// The form a kit's words are entered in, and the one asking two of a new
/// phrase's words back: the screens give their fields the kit's word list
/// by these titles (`KitWords.java`).
pub const ENTER_PHRASE: &str = "Enter your recovery phrase";
pub const CHECK_PHRASE: &str = "Check your recovery phrase";

/// The chrome's prompts, lent to one flow, as the personal space asks
/// them: each kit shown and entered in a form, each key's use the UI's;
/// within a kit screen's sitting, the kit it holds given for the kit entered.
pub(super) struct Asked<'a> {
    prompts: &'a dyn Prompts,
    /// Whether this device shows the code of the pairing the flow is.
    opener: bool,
    /// The sitting the flow began in.
    sitting: Option<Arc<Sitting>>,
    /// The kit this flow entered, for the sitting to hold once it is done,
    /// for what is left of its life from the entry.
    entered: Mutex<Option<Kit>>,
    /// When the kit this flow took from the sitting was entered.
    taken: Mutex<Option<Instant>>,
    /// The part of the kit's life a kit taken from the sitting has left,
    /// at least, as a fraction of it: a flow that shows a new kit takes
    /// the user minutes, which a kit near its end would cut short.
    reserve: u32,
    /// Why the sitting declined a prompt of this flow, once it did.
    cut: Mutex<Option<Why>>,
}

impl<'a> Asked<'a> {
    pub(super) fn new(prompts: &'a dyn Prompts) -> Self {
        Self {
            prompts,
            opener: false,
            sitting: None,
            entered: Mutex::new(None),
            taken: Mutex::new(None),
            reserve: 0,
            cut: Mutex::new(None),
        }
    }

    pub(super) fn opener(prompts: &'a dyn Prompts) -> Self {
        Self {
            opener: true,
            ..Self::new(prompts)
        }
    }

    pub(super) fn within(prompts: &'a dyn Prompts, sitting: Arc<Sitting>) -> Self {
        Self {
            sitting: Some(sitting),
            ..Self::new(prompts)
        }
    }

    /// As [`Asked::within`], a kit taken from the sitting having half its
    /// life left at least: the restore's opening, which shows a new kit.
    pub(super) fn within_reserving(prompts: &'a dyn Prompts, sitting: Arc<Sitting>) -> Self {
        Self {
            reserve: 2,
            ..Self::within(prompts, sitting)
        }
    }

    /// The sitting the flow began in; none for a flow that takes no kit.
    pub(super) fn sitting(&self) -> Option<&Arc<Sitting>> {
        self.sitting.as_ref()
    }

    /// The kit this flow entered, now that it is done.
    pub(super) fn entered(&self) -> Option<Kit> {
        crate::lock(&self.entered).take()
    }

    /// The life a kit taken from the sitting has left, at least.
    fn reserve(&self) -> Duration {
        match (&self.sitting, self.reserve) {
            (Some(sitting), parts) if parts > 0 => sitting.life() / parts,
            _ => Duration::ZERO,
        }
    }

    /// When the kit this flow holds outlives its life (the one it entered
    /// or took from the sitting): none outside a sitting.
    fn deadline(&self) -> Option<Instant> {
        let life = self.sitting.as_ref()?.life();
        let entered = crate::lock(&self.entered).as_ref().map(|kit| kit.at);
        let taken = *crate::lock(&self.taken);
        entered
            .into_iter()
            .chain(taken)
            .min()
            .map(|entry| entry + life)
    }

    /// Why the flow's sitting ended under it, if it did: closed (the
    /// screen, the app in the background), or the kit it entered or took
    /// from the sitting outlived its life from its entry. Every further
    /// prompt is declined then, so the flow ends and drops the kit it holds
    /// at the sitting's own deadlines; the first reason is kept for the
    /// flow's refusal to say.
    fn ended(&self) -> Option<Why> {
        let why = if self.sitting.as_ref()?.ended() {
            Why::SittingClosed
        } else if self.deadline().is_some_and(|at| Instant::now() >= at) {
            Why::KitLapsed
        } else {
            return None;
        };
        Some(*crate::lock(&self.cut).get_or_insert(why))
    }

    /// `form` asked of the chrome, unless the flow's sitting ended.
    fn confirm(&self, form: Form) -> Answer {
        if self.ended().is_some() {
            return Answer::Declined;
        }
        let answer = self.prompts.confirm(form);
        // A form the sitting's end declined (the UI's stop) says that end.
        if !matches!(answer, Answer::Confirmed { .. }) {
            let _ = self.ended();
        }
        answer
    }

    /// A key's prompt, unless the flow's sitting ended.
    fn key(&self, ask: impl FnOnce(&dyn Prompts) -> KeyAnswer) -> KeyAnswer {
        if self.ended().is_some() {
            return KeyAnswer::Declined;
        }
        let answer = ask(self.prompts);
        if matches!(answer, KeyAnswer::Declined) {
            let _ = self.ended();
        }
        answer
    }

    /// The flow's error, as the refusal says it: a decline the sitting's
    /// end made says that end.
    pub(super) fn refused(&self, error: Error) -> Refused {
        match (error, *crate::lock(&self.cut)) {
            (Error::Declined | Error::KitNotWritten, Some(why)) => Refused {
                why,
                ..Refused::default()
            },
            (error, _) => error.into(),
        }
    }
}

/// The user's answer's values zeroized: the words a kit is entered or
/// checked with. The Binder parcel and the UI's text they came from are
/// Java objects, the collector's to reclaim.
fn wipe(mut values: Vec<String>) {
    for value in &mut values {
        value.zeroize();
    }
}

/// A phrase as entered, as the kit's words are: lower case, one space
/// between words.
fn normalized(words: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(words.len()));
    for word in words.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.extend(word.chars().flat_map(char::to_lowercase));
    }
    out
}

/// Two distinct positions among `count` words, drawn, in order.
fn two_of(count: usize) -> (usize, usize) {
    let mut bytes = [0; 4];
    getrandom::getrandom(&mut bytes).expect("the system's randomness");
    let count = count.max(2);
    let first = u16::from_le_bytes([bytes[0], bytes[1]]) as usize % count;
    let second =
        (first + 1 + u16::from_le_bytes([bytes[2], bytes[3]]) as usize % (count - 1)) % count;
    (first.min(second), first.max(second))
}

/// The kit's card's rows: the home's handle and each onion with its SSH
/// host key.
fn card_rows(card: &Card) -> Vec<(String, String)> {
    let mut rows = vec![("Home".to_owned(), hex::encode(card.handle))];
    for (at, onion) in card.onions.iter().enumerate() {
        rows.push((
            format!("Onion {}", at + 1),
            vos_light::tor::onion_address(&onion.key),
        ));
        rows.push((
            format!("Onion {} host key", at + 1),
            hex::encode(onion.ssh_host_key),
        ));
    }
    rows
}

/// A key's answer, its bytes or why there are none.
fn key_answer(answer: KeyAnswer) -> Result<Zeroizing<Vec<u8>>, Error> {
    match answer {
        KeyAnswer::Done(bytes) => Ok(bytes),
        KeyAnswer::Declined => Err(Error::Declined),
        KeyAnswer::Failed(message) => Err(Error::Source(message)),
    }
}

/// 32 bytes of a key's answer.
fn thirty_two(answer: KeyAnswer, what: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let bytes = key_answer(answer)?;
    let mut out = Zeroizing::new([0; 32]);
    if bytes.len() != 32 {
        return Err(Error::Source(format!("{what} is not 32 bytes")));
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

impl Asked<'_> {
    /// Within a sitting, the time left to the kit the flow holds, said
    /// where a new kit is shown: the flow ends with it. Empty outside one.
    fn within_life(&self) -> String {
        let Some(left) = self
            .deadline()
            .map(|at| at.saturating_duration_since(Instant::now()))
        else {
            return String::new();
        };
        format!(
            " Do it within {} min: the old kit you entered is held no longer, and nothing is \
             opened without it.",
            left.as_secs() / 60
        )
    }

    /// What `given` takes of the kit the sitting holds, if it holds one with
    /// enough of its life left.
    fn held<T>(&self, given: impl FnOnce(&Entered) -> Option<T>) -> Option<T> {
        let (held, at) = self.sitting.as_ref()?.give(self.reserve(), given)?;
        *crate::lock(&self.taken) = Some(at);
        Some(held)
    }

    /// The kit the user just entered, for the sitting; none outside one.
    fn enter(&self, entered: impl FnOnce() -> Entered) {
        if self.sitting.is_some() {
            *crate::lock(&self.entered) = Some(Kit {
                entered: entered(),
                at: Instant::now(),
            });
        }
    }

    fn shown(&self, form: Form) -> bool {
        matches!(self.confirm(form), Answer::Confirmed { .. })
    }

    /// Two of the phrase's words asked back, from what the user wrote:
    /// whether both are right; `None` when the user declined.
    fn checked(&self, words: &[&str]) -> Option<bool> {
        let (first, second) = two_of(words.len());
        let answer = self.confirm(Form {
            title: CHECK_PHRASE.into(),
            detail: format!(
                "From what you wrote down, words {} and {}: so a word written wrong is found \
                 now, while the phrase can still be read.",
                first + 1,
                second + 1
            ),
            rows: Vec::new(),
            fields: [first, second]
                .iter()
                .map(|at| Field {
                    label: format!("Word {}", at + 1),
                    value: String::new(),
                })
                .collect(),
            notice: None,
            choices: vec!["Check".into()],
            code: None,
        });
        let Answer::Confirmed { values, .. } = answer else {
            return None;
        };
        let given: Vec<Zeroizing<String>> = values.iter().map(|value| normalized(value)).collect();
        wipe(values);
        Some(
            given.len() == 2
                && given[0].as_str() == words[first]
                && given[1].as_str() == words[second],
        )
    }
}

impl space::Prompts for Asked<'_> {
    fn stage(&self, stage: space::Stage) {
        self.prompts.stage(&stage::words(stage, self.opener));
    }

    /// The phrase shown (with why the one before is void, if one is),
    /// then two of its words asked back before the flow goes on; a wrong
    /// word shows the phrase again, saying so, and so does a check
    /// declined.
    fn show_phrase(&self, words: &str, card: &Card, void: Option<&str>) -> bool {
        let each: Vec<&str> = words.split(' ').collect();
        let mut notice = void.map(str::to_owned);
        loop {
            let rows = each
                .iter()
                .enumerate()
                .map(|(at, word)| (format!("{}", at + 1), (*word).to_owned()))
                .chain(card_rows(card))
                .collect();
            let shown = self.shown(Form {
                title: "Your recovery phrase".into(),
                detail: format!(
                    "Write these 24 words down, in order, with the card below them, and keep \
                     them apart from this phone. They restore your personal space at this home \
                     if every device is lost; this is the only time they are shown.{}",
                    self.within_life()
                ),
                rows,
                fields: Vec::new(),
                notice: notice.take(),
                choices: vec!["I wrote them down".into()],
                code: None,
            });
            if !shown {
                return false;
            }
            match self.checked(&each) {
                Some(true) => return true,
                Some(false) => {
                    notice = Some(
                        "Those were not the words asked: compare what you wrote with the phrase \
                         above, word by word, and correct it."
                            .into(),
                    );
                }
                None => {}
            }
        }
    }

    fn show_card(&self, card: &Card, void: Option<&str>) -> bool {
        self.shown(Form {
            title: "Your recovery key's card".into(),
            detail: format!(
                "Write this card down and keep it with the security key: it names the home a \
                 restore with the key goes to.{}",
                self.within_life()
            ),
            rows: card_rows(card),
            fields: Vec::new(),
            notice: void.map(str::to_owned),
            choices: vec!["I wrote it down".into()],
            code: None,
        })
    }

    fn enter_phrase(&self) -> Option<Zeroizing<String>> {
        if let Some(words) = self.held(|kit| match kit {
            Entered::Words(words) => Some(words.clone()),
            Entered::Touched { .. } => None,
        }) {
            return Some(words);
        }
        let answer = self.confirm(Form {
            title: ENTER_PHRASE.into(),
            detail: "The 24 words you wrote down, in order, separated by spaces.".into(),
            rows: Vec::new(),
            fields: vec![Field {
                label: "Words".into(),
                value: String::new(),
            }],
            notice: None,
            choices: vec!["Go on".into()],
            code: None,
        });
        let Answer::Confirmed { values, .. } = answer else {
            return None;
        };
        let words = normalized(&Zeroizing::new(values.join(" ")));
        wipe(values);
        self.enter(|| Entered::Words(words.clone()));
        Some(words)
    }

    fn approve_admin(&self, approval: &Approval) -> bool {
        let label = &approval.label;
        self.shown(Form {
            title: "Approve a new admin key".into(),
            detail: format!(
                "\"{label}\" asks to replace its admin key. Approve only if that device shows \
                 the same key check: the new key signs nothing until its probation ends."
            ),
            rows: vec![
                ("Device".into(), format!("{} ({label})", approval.device)),
                ("Key check".into(), approval.check.clone()),
                (
                    "Key kept in".into(),
                    if approval.hardware {
                        "hardware"
                    } else {
                        "software"
                    }
                    .into(),
                ),
            ],
            fields: Vec::new(),
            notice: None,
            choices: vec!["Approve".into()],
            code: None,
        })
    }

    fn confirm_pairing(&self, check: &str) -> bool {
        self.shown(Form {
            title: "Pair a new device".into(),
            detail: "Confirm only if the new device shows this same check. Someone else who saw \
                     the code would show another, and would be given your keys."
                .into(),
            rows: vec![("Check".into(), check.to_owned())],
            fields: Vec::new(),
            notice: None,
            choices: vec!["It shows the same".into()],
            code: None,
        })
    }

    fn show_pairing(&self, check: &str) -> bool {
        self.shown(Form {
            title: "Pairing".into(),
            detail: "Your other device asks you to confirm this check. Go on once it is confirmed \
                     there."
                .into(),
            rows: vec![("Check".into(), check.to_owned())],
            fields: Vec::new(),
            notice: None,
            choices: vec!["Go on".into()],
            code: None,
        })
    }

    fn create_source(&self) -> Result<Vec<u8>, Error> {
        let key = key_answer(self.key(|prompts| prompts.create_key(Kind::Keystore)))?;
        Reference::from_bytes(&[&[Kind::Keystore as u8], &key[..]].concat())
            .map(|reference| reference.to_bytes())
            .ok_or_else(|| Error::Source("the source's key handle".into()))
    }

    fn evaluate_source(
        &self,
        source: &[u8],
        input: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        let reference = Reference::from_bytes(source)
            .ok_or_else(|| Error::Source("the source's key handle".into()))?;
        let bytes = reference.to_bytes();
        thirty_two(
            self.key(|prompts| prompts.evaluate_key(reference.kind(), &bytes[1..], input)),
            "the source's output",
        )
    }

    fn create_kit_key(&self) -> Result<Vec<u8>, Error> {
        key_answer(self.key(|prompts| prompts.create_key(Kind::Kit))).map(|id| id.to_vec())
    }

    /// The kit's security key's output; for its discoverable credential
    /// (the kit entered, `id` empty), the one the sitting holds if any.
    fn kit_secret(&self, id: &[u8], salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error> {
        let kit = id.is_empty();
        if kit
            && let Some(secret) = self.held(|kit| match kit {
                Entered::Touched { salt: held, secret } if held == salt => {
                    Some(Zeroizing::clone(secret))
                }
                _ => None,
            })
        {
            return Ok(secret);
        }
        let secret = thirty_two(
            self.key(|prompts| prompts.evaluate_key(Kind::Kit, id, salt)),
            "the security key's output",
        )?;
        if kit {
            self.enter(|| Entered::Touched {
                salt: *salt,
                secret: Box::new(secret.clone()),
            });
        }
        Ok(secret)
    }

    fn create_admin(&self) -> Result<AdminKey, Error> {
        let bytes = key_answer(self.key(|prompts| prompts.create_key(Kind::Admin)))?;
        let (key, flags) = bytes
            .split_first_chunk::<32>()
            .ok_or_else(|| Error::Source("the admin key's answer is short".into()))?;
        let flags = flags.first().copied().unwrap_or(0);
        Ok(AdminKey {
            key: *key,
            hardware: flags & 1 != 0,
            verified_boot: flags & 2 != 0,
        })
    }

    fn sign_admin(&self, key: &[u8; 32], message: &[u8]) -> Result<[u8; 64], Error> {
        let bytes = key_answer(self.key(|prompts| prompts.sign_key(Kind::Admin, key, message)))?;
        <[u8; 64]>::try_from(bytes.as_slice())
            .map_err(|_| Error::Source("a signature is 64 bytes".into()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use space::Prompts as _;

    /// A user who answers the phrase's check from a script: each check's
    /// answer wrong or right, every form seen.
    struct Scripted {
        right: Mutex<VecDeque<bool>>,
        seen: Mutex<Vec<Form>>,
    }

    impl Prompts for Scripted {
        fn confirm(&self, form: Form) -> Answer {
            self.seen.lock().unwrap().push(form.clone());
            if form.title != CHECK_PHRASE {
                return Answer::Confirmed {
                    choice: 0,
                    values: Vec::new(),
                };
            }
            let right = self.right.lock().unwrap().pop_front().expect("scripted");
            let values = form
                .fields
                .iter()
                .map(|field| {
                    let at: usize = field.label["Word ".len()..].parse().unwrap();
                    if right {
                        // As written, the case and spaces aside.
                        format!("  {} ", WORDS[at - 1].to_uppercase())
                    } else {
                        "abandon".into()
                    }
                })
                .collect();
            Answer::Confirmed { choice: 0, values }
        }

        fn create_key(&self, _: Kind) -> KeyAnswer {
            KeyAnswer::Declined
        }

        fn evaluate_key(&self, _: Kind, _: &[u8], _: &[u8; 32]) -> KeyAnswer {
            KeyAnswer::Declined
        }

        fn sign_key(&self, _: Kind, _: &[u8], _: &[u8]) -> KeyAnswer {
            KeyAnswer::Declined
        }
    }

    const WORDS: [&str; 24] = [
        "zoo", "wrist", "vote", "unit", "toast", "swamp", "sun", "spy", "salon", "rich", "pupil",
        "price", "oyster", "nurse", "mule", "milk", "lunar", "loud", "liar", "keep", "invite",
        "hybrid", "habit", "gather",
    ];

    /// A new phrase is asked back, two of its words, before the flow goes
    /// on: a wrong answer shows the phrase again, saying so.
    #[test]
    fn two_words_of_a_new_phrase_are_asked_back() {
        let user = Scripted {
            right: Mutex::new([false, true].into()),
            seen: Mutex::new(Vec::new()),
        };
        let card = Card {
            handle: [1; 32],
            onions: Vec::new(),
        };
        assert!(Asked::new(&user).show_phrase(&WORDS.join(" "), &card, None));
        let seen = user.seen.lock().unwrap();
        let titles: Vec<&str> = seen.iter().map(|form| form.title.as_str()).collect();
        assert_eq!(
            titles,
            [
                "Your recovery phrase",
                CHECK_PHRASE,
                "Your recovery phrase",
                CHECK_PHRASE
            ]
        );
        assert!(seen[0].notice.is_none());
        assert!(seen[2].notice.is_some(), "the wrong word said");
        let asked: Vec<&str> = seen[1].fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(asked.len(), 2);
        assert_ne!(asked[0], asked[1]);
    }

    #[test]
    fn a_phrase_entered_is_read_as_the_kit_reads_it() {
        assert_eq!(
            normalized("  Zoo\tWRIST \n vote ").as_str(),
            "zoo wrist vote"
        );
        for _ in 0..64 {
            let (first, second) = two_of(24);
            assert!(first < second && second < 24);
        }
    }
}
