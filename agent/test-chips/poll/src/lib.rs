//! A poll of a space's members, each voting by its pseudonym: auth guards
//! (`identity-and-authority.md` §5), one `once` in the scope `"vote"`,
//! another in `"vote/2"`, and a plain one, `"login"`. Its agent needs the
//! credential chip.
use vos_chip::prelude::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub enum PollError {
    /// Choice 0 is no choice: the handler refuses it.
    #[codec(index = 0)]
    NoChoice,
}

#[chip]
pub struct Poll {
    votes: Table<u8, u32>,
    logins: Datum<u64>,
}

#[messages]
impl Poll {
    /// One vote for `choice`, once a member: the count after it.
    #[msg(credential = Auth("vote"), once)]
    pub async fn vote(
        &mut self,
        _nullifier: ProvenNullifier,
        choice: u8,
    ) -> Result<u32, PollError> {
        self.cast(choice)
    }

    /// One vote of the next round, a scope of its own.
    #[msg(credential = Auth("vote/2"), once)]
    pub async fn vote_again(
        &mut self,
        _nullifier: ProvenNullifier,
        choice: u8,
    ) -> Result<u32, PollError> {
        self.cast(choice)
    }

    /// A member signed in: its pseudonym in the scope `"login"`.
    #[msg(credential = Auth("login"))]
    pub async fn login(&mut self, nullifier: ProvenNullifier) -> Option<[u8; 32]> {
        self.logins.set(&(self.logins.get_or_default() + 1));
        Some(nullifier.0)
    }

    /// The votes `choice` holds.
    #[msg]
    pub async fn tally(&self, choice: u8) -> u32 {
        self.votes.get(&choice).unwrap_or(0)
    }

    /// The sign-ins so far.
    #[msg]
    pub async fn logins(&self) -> u64 {
        self.logins.get_or_default()
    }
}

impl Poll {
    fn cast(&mut self, choice: u8) -> Result<u32, PollError> {
        if choice == 0 {
            return Err(PollError::NoChoice);
        }
        let count = self.votes.get(&choice).unwrap_or(0) + 1;
        self.votes.insert(&choice, &count);
        Ok(count)
    }
}
