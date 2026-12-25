//! The relations the chips meet on: what a chip draws and reads of them
//! ([`ComponentLookupElements`]), the ones a proof has drawn
//! ([`AllLookupElements`]) and the prover's fractions over them
//! ([`LogupTraceBuilder`]).

use alloc::{string::String, sync::Arc, vec, vec::Vec};
use core::any::Any;
use core::fmt::Debug;

use num_traits::{One, Zero};
use stwo::core::channel::Channel;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo_constraint_framework::Relation;

#[cfg(feature = "prover")]
mod logup_trace_builder;
mod range_check;
mod relations;

#[cfg(feature = "prover")]
pub use self::logup_trace_builder::LogupTraceBuilder;
pub use self::relations::{
    MAX_RELATION_WIDTH, MEMORY_WORD_SIZE, PROG_MEMORY_N_FLAG_BYTES, PROG_MEMORY_N_FLAGS,
    boundary_relation_challenges,
};
pub use self::{
    range_check::Range256LookupElements,
    relations::{
        BitcountLookupElements, BitwiseAndByteLookupElements, BitwiseAndLookupElements,
        BitwiseLookupElements, Blake2bCallLookupElements, Blake2bCompressionLookupElements,
        ByteToBitsLookupElements, CompareLookupElements, DataWordLookupElements,
        DivRemLookupElements, IoHashLookupElements, JumpTableLookupElements,
        MemoryAccessLookupElements, MemoryWordLookupElements, MerkleNodeLookupElements,
        MultiplicationLookupElements, PopcountLookupElements, Poseidon2CallLookupElements,
        PowerOfTwoLookupElements, ProgramExecutionLookupElements, ProgramMemoryLookupElements,
        RegisterMemoryLookupElements, WitnessCallLookupElements,
    },
};

/// One relation, as Stwo's `relation!` declares it.
pub(crate) trait SingleRelation: AnyRelation + Clone {
    /// Its challenges from the transcript.
    fn drawn(channel: &mut impl Channel) -> Self;

    /// Fixed challenges, for what does not depend on them.
    fn undrawn() -> Self;
}

/// A [`SingleRelation`] whose type is known when it runs.
pub(crate) trait AnyRelation: Any + Debug + Send + Sync {
    fn challenges(&self) -> RelationChallenges;
}

macro_rules! single_relations {
    ($($relation:ty),* $(,)?) => {
        $(
            impl SingleRelation for $relation {
                fn drawn(channel: &mut impl Channel) -> Self {
                    <$relation>::draw(channel)
                }

                fn undrawn() -> Self {
                    <$relation>::dummy()
                }
            }

            impl AnyRelation for $relation {
                fn challenges(&self) -> RelationChallenges {
                    RelationChallenges::of(self)
                }
            }
        )*
    };
}

single_relations![
    ProgramExecutionLookupElements,
    RegisterMemoryLookupElements,
    ProgramMemoryLookupElements,
    JumpTableLookupElements,
    Range256LookupElements,
    MemoryAccessLookupElements,
    BitwiseAndLookupElements,
    BitwiseAndByteLookupElements,
    PowerOfTwoLookupElements,
    PopcountLookupElements,
    BitcountLookupElements,
    Blake2bCallLookupElements,
    Blake2bCompressionLookupElements,
    MerkleNodeLookupElements,
    MultiplicationLookupElements,
    BitwiseLookupElements,
    CompareLookupElements,
    DivRemLookupElements,
    ByteToBitsLookupElements,
    WitnessCallLookupElements,
    Poseidon2CallLookupElements,
    IoHashLookupElements,
    MemoryWordLookupElements,
    DataWordLookupElements,
];

/// The drawn relations, in the order the channel drew them: the leaf
/// circuits, so a kernel's program id, are compiled over
/// [`AllLookupElements::relation_challenges`]'s order.
#[derive(Default, Debug, Clone)]
pub struct AllLookupElements(Vec<Arc<dyn AnyRelation>>);

impl AllLookupElements {
    fn find<R: SingleRelation>(&self) -> Option<&R> {
        self.0.iter().find_map(|relation| {
            let relation: &dyn Any = &**relation;
            relation.downcast_ref()
        })
    }

    /// Every drawn relation's challenges, in the order drawn.
    pub fn relation_challenges(&self) -> Vec<RelationChallenges> {
        self.0
            .iter()
            .map(|relation| relation.challenges())
            .collect()
    }
}

impl<R: SingleRelation> AsRef<R> for AllLookupElements {
    /// The relation of type `R`, which a chip must have drawn.
    fn as_ref(&self) -> &R {
        self.find()
            .unwrap_or_else(|| panic!("{} is not drawn", core::any::type_name::<R>()))
    }
}

/// A drawn relation's name and challenges: `z` and the powers
/// `1, α, α², …` its tuples combine with, one per limb. A tuple `v`
/// enters the logup as `Σ_i α^i·v_i − z`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationChallenges {
    pub name: String,
    pub z: SecureField,
    pub alpha_powers: Vec<SecureField>,
}

impl RelationChallenges {
    /// Read through the relation's own `combine`: `combine([]) = −z`, and
    /// the tuple with a one at limb `i` combines to `α^i − z`.
    pub fn of<R: Relation<BaseField, SecureField>>(relation: &R) -> Self {
        let z = -relation.combine(&[]);
        let alpha_powers = (0..relation.get_size())
            .map(|i| {
                let mut unit = vec![BaseField::zero(); i + 1];
                unit[i] = BaseField::one();
                relation.combine(&unit) + z
            })
            .collect();
        Self {
            name: relation.get_name().into(),
            z,
            alpha_powers,
        }
    }
}

/// The relations a chip enters: one, or a tuple of them.
pub(crate) trait ComponentLookupElements {
    /// Fixed challenges, for what does not depend on them.
    fn dummy() -> Self;

    /// The chip's relations among the drawn ones.
    fn get(lookup_elements: &AllLookupElements) -> Self;

    /// Draws, in the order the chip names them, those not drawn yet.
    fn draw(lookup_elements: &mut AllLookupElements, channel: &mut impl Channel);
}

impl<R: SingleRelation> ComponentLookupElements for R {
    fn dummy() -> Self {
        R::undrawn()
    }

    fn get(lookup_elements: &AllLookupElements) -> Self {
        let relation: &R = lookup_elements.as_ref();
        relation.clone()
    }

    fn draw(lookup_elements: &mut AllLookupElements, channel: &mut impl Channel) {
        if lookup_elements.find::<R>().is_none() {
            lookup_elements.0.push(Arc::new(R::drawn(channel)));
        }
    }
}

macro_rules! relation_tuples {
    ($(($($relation:ident),*))*) => {
        $(impl<$($relation: ComponentLookupElements),*> ComponentLookupElements
            for ($($relation,)*)
        {
            fn dummy() -> Self {
                ($($relation::dummy(),)*)
            }

            fn get(lookup_elements: &AllLookupElements) -> Self {
                ($($relation::get(lookup_elements),)*)
            }

            fn draw(lookup_elements: &mut AllLookupElements, channel: &mut impl Channel) {
                $($relation::draw(lookup_elements, channel);)*
            }
        })*
    };
}

relation_tuples! {
    (A, B)
    (A, B, C)
    (A, B, C, D)
    (A, B, C, D, E)
}
