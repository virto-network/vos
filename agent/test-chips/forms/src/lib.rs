//! Methods of every argument shape a description says: what the package's
//! description is read against.
use vos_chip::prelude::*;

pub mod wire {
    use vos_chip::prelude::*;

    /// A size named as the crate's other one is.
    #[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
    pub struct Size(pub u16, pub u16);

    #[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
    pub struct Label {
        pub text: String,
        pub size: Size,
        pub r#type: super::Paint,
    }

    /// A type of arguments of its own, which no definition fits.
    #[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
    pub struct Page<T: Encode + Decode> {
        pub items: Vec<T>,
    }
}

use wire::{Label, Page};

#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Size {
    pub grams: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum Paint {
    #[codec(index = 3)]
    Plain,
    Mixed {
        parts: Vec<(Paint, u8)>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Unit;

#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub enum FormError {
    Refused(String),
}

/// What no method names is in no description.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct Row {
    pub count: u64,
}

/// An alias of a type the crate defines, and one of a type it does not.
pub type Weight = Size;
pub type Code = [u8; 4];

#[chip]
pub struct Forms {
    rows: Table<u32, Row>,
}

impl Forms {
    const PAIR: usize = 2;
}

#[messages]
impl Forms {
    #[msg]
    pub async fn unit(&mut self) {
        self.rows.insert(&0, &Row { count: 1 });
    }

    #[msg]
    pub async fn one(&self, r#type: u8) -> u64 {
        u64::from(r#type)
    }

    #[msg]
    pub async fn several(&self, flag: bool, text: String, bytes: Vec<u8>) -> Unit {
        let _ = (flag, text, bytes);
        Unit
    }

    #[msg]
    pub async fn structure(&self, label: Label, size: Size) -> wire::Size {
        let _ = size;
        label.size
    }

    #[msg]
    pub async fn choice(&self, paint: Paint) -> Option<Paint> {
        Some(paint)
    }

    #[msg]
    pub async fn nested(
        &self,
        pairs: Vec<(u8, Option<Size>)>,
        key: [u8; Self::PAIR],
        sorted: BTreeMap<u32, BTreeSet<u16>>,
    ) -> Result<Vec<Label>, FormError> {
        Err(FormError::Refused(format!(
            "{} {key:?} {}",
            pairs.len(),
            sorted.len()
        )))
    }

    #[msg]
    pub async fn aliased(&self, weight: Weight, code: Code) -> u32 {
        weight.grams + u32::from(code[0])
    }

    #[msg]
    pub async fn opaque(&self, ctx: &Query<Self>, page: Page<u8>) -> Principal {
        let _ = page;
        ctx.caller()
    }
}
