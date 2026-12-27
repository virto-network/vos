//! A run's tree, proved node by node (`proving.md` §3.4): each segment's
//! leaf, the fold of two nodes, and the wrap of the root. Every node is of
//! the padded shape.
//!
//! The tree is built as the segments are proved: a segment's proof is
//! dropped once its leaf is made, and a leaf is folded as soon as the
//! subtree beside it is whole, so a run of `n` segments holds one segment's
//! proof and at most `log2(n) + 1` nodes at a time.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use stwo::core::fields::qm31::SecureField;
use vos_pvm_prover::core::step::TraceStep;
use vos_pvm_prover::format::SEGMENT;
use vos_pvm_prover::poseidon2::P2Hash;
use vos_pvm_prover::program_id::{IdPreimage, KernelEntry, KernelProgram};
use vos_pvm_prover::shape::KernelShape;
use vos_pvm_prover::{KernelSegment, Proof, Run, SegmentError};
use vos_pvm_wrap_verifier::{PUBLIC_WORDS, PublicWords, WrapProof};

use crate::context::Finalized;
use crate::fold::{FoldCircuit, Proved};
use crate::leaf::{LeafCircuit, NodeOutput};
use crate::masked::{Drawn, drawn_in};
use crate::prove::{CircuitError, RecursionProof};
use crate::verifier::WitnessError;
use crate::wrap::{self, WrapCircuit};

/// A node of a tree, proved: its proof and the output it states.
#[derive(Clone, Debug)]
pub struct Node {
    pub proof: RecursionProof,
    pub output: NodeOutput,
}

impl Node {
    /// The node as a fold's or the wrap's child.
    pub fn proved(&self) -> Proved<'_> {
        Proved {
            proof: &self.proof,
            output: &self.output,
        }
    }
}

/// Why a node cannot be proved.
#[derive(Debug)]
pub enum TreeError {
    /// A child's or a segment's values cannot be laid out.
    Witness(WitnessError),
    /// A node's witness does not satisfy its circuit: the node, `leaf`,
    /// `fold` or `wrap`, and the piece of its circuit that refuses the
    /// witness.
    Unsatisfied {
        node: &'static str,
        piece: &'static str,
    },
    /// The circuit does not prove.
    Prove(CircuitError),
    /// A segment of the run does not prove in its program's shape.
    Segment(SegmentError),
    /// The run has no step.
    Empty,
    /// The wrap's proof does not fit its format's layout.
    Bytes,
    /// Its caller ended the proving between two segments
    /// ([`prove_final_while`]).
    Stopped,
}

impl TreeError {
    /// `error`, met finalizing or proving a `node`.
    fn of(node: &'static str) -> impl Fn(CircuitError) -> Self {
        move |error| match error {
            CircuitError::Witness(piece) => Self::Unsatisfied { node, piece },
            error => Self::Prove(error),
        }
    }

    /// What failed, and nothing of the values it failed on, which an error's
    /// `Debug` may hold: a text to log. The node and the piece of
    /// [`TreeError::Unsatisfied`] are names, to log beside it.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Witness(_) => "a node's values do not lay out",
            Self::Unsatisfied { .. } => "a node's witness does not satisfy its circuit",
            Self::Prove(_) => "a node's circuit does not prove",
            Self::Segment(_) => "a segment does not prove",
            Self::Empty => "the run has no step",
            Self::Bytes => "the wrap does not fit its format's layout",
            Self::Stopped => "the proof was stopped",
        }
    }
}

impl From<SegmentError> for TreeError {
    fn from(error: SegmentError) -> Self {
        Self::Segment(error)
    }
}

impl From<WitnessError> for TreeError {
    fn from(error: WitnessError) -> Self {
        Self::Witness(error)
    }
}

/// What a run's proofs took: how many of each kind, and the time each kind
/// took in all.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub segments: usize,
    pub leaves: usize,
    pub folds: usize,
    pub segments_took: Duration,
    pub leaves_took: Duration,
    pub folds_took: Duration,
    /// The wrap's, by [`prove_final`].
    pub wrap_took: Duration,
}

impl Stats {
    /// Their time in all.
    pub fn took(&self) -> Duration {
        self.segments_took + self.leaves_took + self.folds_took + self.wrap_took
    }
}

/// A proof of a run's tree as it is built, before the wrap: what never
/// leaves the prover role. Shown to a watcher only under the `watch`
/// feature, a carrier audit's (`prove_run_watched`).
pub enum Built<'a> {
    /// A segment's proof, at its position.
    Segment(&'a KernelSegment),
    /// A segment's leaf.
    Leaf(&'a Node),
    /// The fold of two nodes.
    Fold(&'a Node),
    /// The masked wrap's randomness, as it was drawn
    /// ([`crate::masked::drawn_in`]); its proof, the final one, is public.
    Wrap(&'a [Drawn]),
}

#[cfg(feature = "watch")]
impl Built<'_> {
    /// Its proof's trees' roots, in tree order: none for the wrap's.
    pub fn roots(&self) -> Vec<[u8; 32]> {
        match self {
            Self::Wrap(_) => Vec::new(),
            Self::Segment(segment) => segment
                .proof
                .stark_proof
                .commitments()
                .iter()
                .map(|root| root.to_bytes())
                .collect(),
            Self::Leaf(node) | Self::Fold(node) => node
                .proof
                .stark_proof
                .0
                .commitments
                .iter()
                .map(P2Hash::to_bytes)
                .collect(),
        }
    }

    /// Its proof's serde form, as postcard lays it out: none for the
    /// wrap's.
    pub fn encoding(&self) -> Vec<u8> {
        match self {
            Self::Wrap(_) => Ok(Vec::new()),
            Self::Segment(segment) => postcard::to_allocvec(&segment.proof),
            Self::Leaf(node) | Self::Fold(node) => postcard::to_allocvec(&node.proof),
        }
        .expect("a proof encodes")
    }
}

/// The class whose budgets a run of `shape` is cut by: the first of the
/// most steps, so a run is cut in as few segments as its steps need (a
/// window its pages overflow is cut again, by `prove_kernel`).
pub fn cut_class(shape: &KernelShape) -> usize {
    shape
        .classes
        .iter()
        .enumerate()
        .max_by_key(|(class, sizes)| (sizes.log_steps, core::cmp::Reverse(*class)))
        .map_or(0, |(class, _)| class)
}

/// Whether a proof under way goes on, asked after each segment's leaf and
/// the folds it completes: the segments proved so far, and those the run is
/// planned in by then.
pub type GoOn<'a> = &'a mut (dyn FnMut(usize, usize) -> bool + Send);

/// The nodes of a tree of adjacent pairs, an odd node carried up a level,
/// folded as its leaves come in order: the whole subtrees so far, each of
/// twice the leaves of the next, so `n` leaves hold at most `log2(n) + 1`.
struct Folding<T> {
    /// Each whole subtree and its height, the tallest first.
    whole: Vec<(u32, T)>,
}

impl<T> Folding<T> {
    fn new() -> Self {
        Self { whole: Vec::new() }
    }

    /// The next leaf: folded with the subtree before it while the two are
    /// of one height.
    fn push<E>(&mut self, leaf: T, mut fold: impl FnMut(T, T) -> Result<T, E>) -> Result<(), E> {
        let (mut height, mut node) = (0, leaf);
        while let Some((_, left)) = self.whole.pop_if(|(left, _)| *left == height) {
            node = fold(left, node)?;
            height += 1;
        }
        self.whole.push((height, node));
        Ok(())
    }

    /// The root, once the last leaf came: the subtrees left folded from
    /// the smallest, which carries an odd node up to the level of its
    /// pair. None of no leaf.
    fn root<E>(mut self, mut fold: impl FnMut(T, T) -> Result<T, E>) -> Result<Option<T>, E> {
        let Some((_, mut root)) = self.whole.pop() else {
            return Ok(None);
        };
        while let Some((_, left)) = self.whole.pop() {
            root = fold(left, root)?;
        }
        Ok(Some(root))
    }
}

/// `run`, a whole run of `program` from `entry` to its halt (as its tracer
/// records it), proved to one root: cut by the budgets of its class of the
/// most steps (the first such), its steps and its pages, and each segment
/// proved at the first class that holds it
/// ([`vos_pvm_prover::prove_kernel_each`]), each verified in its class's
/// leaf at its position, and the leaves folded in adjacent pairs, an odd
/// node carried up a level. The root states the run from its entry to its
/// halt, its io-hash the run's.
pub fn prove_run(
    program: &KernelProgram,
    entry: &KernelEntry,
    run: &Run<impl TraceStep>,
) -> Result<(Node, Stats), TreeError> {
    run_watched(program, entry, run, &mut |_| {}, &mut |_, _| true)
}

/// [`prove_run`], each segment, leaf and fold shown to `watch` as it is
/// proved.
#[cfg(feature = "watch")]
pub fn prove_run_watched(
    program: &KernelProgram,
    entry: &KernelEntry,
    run: &Run<impl TraceStep>,
    watch: &mut (dyn FnMut(Built<'_>) + Send),
) -> Result<(Node, Stats), TreeError> {
    run_watched(program, entry, run, watch, &mut |_, _| true)
}

fn run_watched(
    program: &KernelProgram,
    entry: &KernelEntry,
    run: &Run<impl TraceStep>,
    watch: &mut (dyn FnMut(Built<'_>) + Send),
    go_on: GoOn<'_>,
) -> Result<(Node, Stats), TreeError> {
    vos_pvm_prover::on_prover_pool(|| run_on_pool(program, entry, run, watch, go_on))
}

/// [`run_watched`], its caller on the prover's pool.
fn run_on_pool(
    program: &KernelProgram,
    entry: &KernelEntry,
    run: &Run<impl TraceStep>,
    watch: &mut (dyn FnMut(Built<'_>) + Send),
    go_on: GoOn<'_>,
) -> Result<(Node, Stats), TreeError> {
    /// The fold of `left` and `right`, shown to `watch` and counted.
    fn folded(
        (circuit, preimage, word): (&FoldCircuit, &IdPreimage, P2Hash),
        (left, right): (Node, Node),
        watch: &mut (dyn FnMut(Built<'_>) + Send),
        stats: &mut Stats,
    ) -> Result<Node, TreeError> {
        let node = fold(circuit, &left, &right, preimage, word)?;
        watch(Built::Fold(&node));
        stats.folds += 1;
        Ok(node)
    }
    let cut = cut_class(&program.shape);
    let id = P2Hash(program.id().felts());
    let fold_word = FoldCircuit::word();
    let preimage = program.id_preimage();
    let circuit = FoldCircuit::new();
    let folds = (&circuit, &preimage, fold_word);
    let mut leaves = BTreeMap::new();
    let mut folding = Folding::new();
    let mut stats = Stats::default();
    let started = Instant::now();
    vos_pvm_prover::prove_kernel_each(run, &program.shape, cut, &SEGMENT, |segment, planned| {
        watch(Built::Segment(&segment));
        let leafed = Instant::now();
        let class = leaves
            .entry(segment.class)
            .or_insert_with(|| LeafCircuit::of_class(program, entry, segment.class));
        let node = leaf(class, &segment.proof, id, fold_word, stats.leaves as u32)?;
        drop(segment);
        watch(Built::Leaf(&node));
        stats.segments += 1;
        stats.leaves += 1;
        stats.leaves_took += leafed.elapsed();
        let folded_from = Instant::now();
        folding.push(node, |left, right| {
            folded(folds, (left, right), watch, &mut stats)
        })?;
        stats.folds_took += folded_from.elapsed();
        if go_on(stats.segments, planned) {
            Ok(())
        } else {
            Err(TreeError::Stopped)
        }
    })?;
    stats.segments_took = started
        .elapsed()
        .saturating_sub(stats.leaves_took + stats.folds_took);
    let folded_from = Instant::now();
    let root = folding
        .root(|left, right| folded(folds, (left, right), watch, &mut stats))?
        .ok_or(TreeError::Empty)?;
    stats.folds_took += folded_from.elapsed();
    Ok((root, stats))
}

/// `run`, a whole run of `program` from `entry` to its halt, proved to its
/// final proof: [`prove_run`], then the root's [`wrap()`], masked under
/// `format::MASKED_WRAP`, its bytes the format's fixed layout; and what
/// each stage took. The statement it proves is the program's id and the
/// run's io-hash.
pub fn prove_final(
    program: &KernelProgram,
    entry: &KernelEntry,
    run: &Run<impl TraceStep>,
) -> Result<(Vec<u8>, Stats), TreeError> {
    final_watched(program, entry, run, &mut |_| {}, &mut |_, _| true)
}

/// [`prove_final`] for as long as `go_on` says: a no ends the proving
/// between two segments with [`TreeError::Stopped`], nothing of it kept.
/// The folds left after the last segment and the wrap are not asked of.
pub fn prove_final_while(
    program: &KernelProgram,
    entry: &KernelEntry,
    run: &Run<impl TraceStep>,
    go_on: GoOn<'_>,
) -> Result<(Vec<u8>, Stats), TreeError> {
    final_watched(program, entry, run, &mut |_| {}, go_on)
}

/// [`prove_final_while`], each segment, leaf and fold shown to `watch` as
/// it is proved ([`prove_run_watched`]), then the wrap's randomness.
#[cfg(feature = "watch")]
pub fn prove_final_watched(
    program: &KernelProgram,
    entry: &KernelEntry,
    run: &Run<impl TraceStep>,
    watch: &mut (dyn FnMut(Built<'_>) + Send),
    go_on: GoOn<'_>,
) -> Result<(Vec<u8>, Stats), TreeError> {
    final_watched(program, entry, run, watch, go_on)
}

fn final_watched(
    program: &KernelProgram,
    entry: &KernelEntry,
    run: &Run<impl TraceStep>,
    watch: &mut (dyn FnMut(Built<'_>) + Send),
    go_on: GoOn<'_>,
) -> Result<(Vec<u8>, Stats), TreeError> {
    vos_pvm_prover::on_prover_pool(|| {
        let (root, mut stats) = run_on_pool(program, entry, run, watch, go_on)?;
        let started = Instant::now();
        // On the pool, as the randomness is kept by the thread that draws it.
        let (wrapped, drawn) = drawn_in(|| wrap(&root, &program.id_preimage()));
        let (proof, ..) = wrapped?;
        watch(Built::Wrap(&drawn));
        let bytes = crate::wrap::proof_bytes(&proof).ok_or(TreeError::Bytes)?;
        stats.wrap_took = started.elapsed();
        Ok((bytes, stats))
    })
}

/// `segment`'s leaf, `circuit`, at `position` of a run of the program
/// `program` under the fold word `fold_word`, proved.
pub fn leaf(
    circuit: &LeafCircuit,
    segment: &Proof,
    program: P2Hash,
    fold_word: P2Hash,
    position: u32,
) -> Result<Node, TreeError> {
    let (values, output) = circuit.values(segment, program, fold_word, position)?;
    let finalized = circuit.finalize(&values).map_err(TreeError::of("leaf"))?;
    let proof =
        crate::prove(&finalized.circuit, &finalized.witness).map_err(TreeError::of("leaf"))?;
    Ok(Node { proof, output })
}

/// The fold of `left` and `right` under the program whose id's preimage is
/// `program` and the fold word `fold_word`, proved.
pub fn fold(
    circuit: &FoldCircuit,
    left: &Node,
    right: &Node,
    program: &IdPreimage,
    fold_word: P2Hash,
) -> Result<Node, TreeError> {
    let (values, output) = circuit.values(left.proved(), right.proved(), program, fold_word)?;
    let finalized = circuit.finalize(&values).map_err(TreeError::of("fold"))?;
    let proof =
        crate::prove(&finalized.circuit, &finalized.witness).map_err(TreeError::of("fold"))?;
    Ok(Node { proof, output })
}

/// The wrap of `root` under the program whose id's preimage is `program`,
/// proved masked under `format::MASKED_WRAP` ([`wrap::prove`]): its proof,
/// the statement it carries and its public words.
pub fn wrap(
    root: &Node,
    program: &IdPreimage,
) -> Result<(WrapProof, PublicWords, [u32; PUBLIC_WORDS]), TreeError> {
    wrap_with(root, program, wrap::prove)
}

/// [`wrap()`], proved by `prove`.
pub fn wrap_with(
    root: &Node,
    program: &IdPreimage,
    prove: impl FnOnce(&Finalized<SecureField>) -> Result<WrapProof, CircuitError>,
) -> Result<(WrapProof, PublicWords, [u32; PUBLIC_WORDS]), TreeError> {
    let circuit = WrapCircuit::get();
    let (values, statement) = circuit.values(root.proved(), program)?;
    let finalized = circuit.finalize(&values).map_err(TreeError::of("wrap"))?;
    let words = wrap::public_words(&finalized);
    let proof = prove(&finalized).map_err(TreeError::of("wrap"))?;
    Ok((proof, statement, words))
}

#[cfg(test)]
mod tests {
    use vos_pvm_prover::shape::{ClassShape, KernelShape};

    use super::cut_class;

    fn shape(classes: &[(u8, u16)]) -> KernelShape {
        KernelShape {
            components: 0,
            classes: classes
                .iter()
                .map(|&(log_steps, pages)| ClassShape {
                    log_steps,
                    pages,
                    log_sizes: Vec::new(),
                })
                .collect(),
        }
    }

    /// A witness its circuit refuses names its node and the piece; every
    /// other failure of a circuit is the circuit's.
    #[test]
    fn an_unsatisfied_witness_names_its_node_and_piece() {
        use super::{CircuitError, TreeError};
        let error = TreeError::of("fold")(CircuitError::Witness("fold: continuity"));
        assert!(matches!(
            error,
            TreeError::Unsatisfied {
                node: "fold",
                piece: "fold: continuity"
            }
        ));
        assert_eq!(
            error.reason(),
            "a node's witness does not satisfy its circuit"
        );
        let error = TreeError::of("wrap")(CircuitError::Entropy);
        assert!(matches!(error, TreeError::Prove(CircuitError::Entropy)));
    }

    /// A run is cut by its class of the most steps, the first such: the
    /// derivation's classes, short, 32k and short with room for an
    /// argument, cut at the 32k one.
    #[test]
    fn a_run_is_cut_by_its_class_of_the_most_steps() {
        assert_eq!(cut_class(&shape(&[(12, 8), (15, 8), (12, 24)])), 1);
        assert_eq!(cut_class(&shape(&[(15, 8), (15, 24)])), 0);
        assert_eq!(cut_class(&shape(&[(12, 8)])), 0);
        assert_eq!(cut_class(&shape(&[])), 0);
    }

    /// The tree of adjacent pairs, an odd node carried up a level, over
    /// `leaves`: built a level at a time, all its leaves held.
    fn paired(leaves: Vec<String>) -> Option<String> {
        let mut nodes = leaves;
        while nodes.len() > 1 {
            let mut level = Vec::new();
            let mut pending = nodes.into_iter();
            while let Some(left) = pending.next() {
                level.push(match pending.next() {
                    Some(right) => format!("({left} {right})"),
                    None => left,
                });
            }
            nodes = level;
        }
        nodes.pop()
    }

    /// Leaves folded as they come make the tree of adjacent pairs, an odd
    /// node carried up a level, and hold at most `log2(n) + 1` nodes on
    /// the way.
    #[test]
    fn leaves_folded_as_they_come_make_the_tree_of_adjacent_pairs() {
        let fold = |left: String, right: String| Ok::<_, ()>(format!("({left} {right})"));
        assert_eq!(super::Folding::<String>::new().root(fold), Ok(None));
        for count in 1..=67usize {
            let leaves: Vec<String> = (0..count).map(|leaf| leaf.to_string()).collect();
            let mut folding = super::Folding::new();
            for (at, leaf) in leaves.iter().enumerate() {
                folding.push(leaf.clone(), fold).unwrap();
                assert!(folding.whole.len() <= (at + 1).ilog2() as usize + 1);
            }
            assert_eq!(
                folding.root(fold).unwrap(),
                paired(leaves),
                "{count} leaves"
            );
        }
    }
}
