//! The generator: a model of Llama's shape, its next token's likelihoods
//! after the tokens before it.
//!
//! Candle multiplies the weights. The rest is here, over plain slices and on
//! candle's threads: attention in one pass a head over keys and values laid
//! out head by head, the norms and the activation.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::{Arc, Mutex, PoisonError};

use candle_core::quantized::gguf_file::{Content, Value};
use candle_core::{CpuStorage, utils};

use super::map::Map;
use super::matrix::{Matrix, Place};
use crate::backend::{Stop, Unmet};

/// What every model of this shape says in its file.
const KIND: &str = "llama";
/// How many rows of a prompt one thread attends for before it takes more.
const ROWS: usize = 16;
/// How many numbers of an activation one thread takes at a time.
const PART: usize = 1024;

pub struct Llama {
    shape: Shape,
    words: Matrix,
    layers: Vec<Layer>,
    norm: Vec<f32>,
    out: Matrix,
    /// How fast each pair of a head's numbers turns with its position.
    turns: Vec<f32>,
}

#[derive(Clone, Copy)]
struct Shape {
    /// Numbers a token.
    width: usize,
    heads: usize,
    /// Heads of keys and values, each shared by as many of the others.
    key_heads: usize,
    /// Numbers a head.
    head: usize,
    /// Added to a row's mean square before its root.
    epsilon: f32,
    /// Tokens it knows.
    vocabulary: usize,
    /// Tokens it was made to attend to.
    context: usize,
}

struct Layer {
    before: Vec<f32>,
    query: Matrix,
    key: Matrix,
    value: Matrix,
    attended: Matrix,
    after: Vec<f32>,
    gate: Matrix,
    up: Matrix,
    down: Matrix,
}

/// What the app is told of a model whose weights are damaged.
const NO_NUMBER: &str = "what it computes is no number";

/// The tensors of a file, each taken once.
struct Tensors<'a> {
    map: &'a Arc<Map>,
    /// The dimensions of each one left, and where it is.
    left: HashMap<&'a str, (&'a [usize], Place)>,
}

impl<'a> Tensors<'a> {
    /// Those of `content`, if each is whole in the file, in bytes of its own.
    fn of(content: &'a Content, map: &'a Arc<Map>) -> Result<Self, String> {
        let (start, end) = (content.tensor_data_offset, map.bytes().len());
        let mut left = HashMap::new();
        for (name, info) in &content.tensor_infos {
            let (shape, kind) = (info.shape.dims(), info.ggml_dtype);
            // With what is read from the file, none of this may wrap.
            let place = || {
                let mut sizes = shape.iter();
                let count = sizes.try_fold(1usize, |all, n| all.checked_mul(*n))?;
                let len = (count / kind.block_size()).checked_mul(kind.type_size())?;
                let at = usize::try_from(start.checked_add(info.offset)?).ok()?;
                // Each row is blocks of its own.
                let whole = shape.last()?.is_multiple_of(kind.block_size());
                let fits = at.checked_add(len)? <= end;
                (whole && fits).then_some(Place { kind, at, len })
            };
            let place = place().ok_or_else(|| format!("`{name}` is not whole in the file"))?;
            left.insert(name.as_str(), (shape, place));
        }
        let places = left
            .values()
            .map(|(_, place)| (place.at, place.at + place.len));
        let mut places: Vec<_> = places.collect();
        places.sort_unstable();
        if places.windows(2).any(|two| two[0].1 > two[1].0) {
            return Err("its tensors overlap".into());
        }
        Ok(Self { map, left })
    }

    /// Where the tensor `name` is, which is to have the dimensions `shape`.
    fn take(&mut self, name: &str, shape: &[usize]) -> Result<Place, String> {
        let found = self.left.remove(name);
        let (found, place) = found.ok_or_else(|| format!("it has no `{name}`"))?;
        match found == shape {
            true => Ok(place),
            false => Err(format!("`{name}` is {found:?}, where {shape:?} is right")),
        }
    }

    fn matrix(&mut self, name: &str, shape: (usize, usize)) -> Result<Matrix, String> {
        let place = self.take(name, &[shape.0, shape.1])?;
        Matrix::new(self.map, place, shape).map_err(|error| format!("`{name}`: {error}"))
    }

    fn vector(&mut self, name: &str, count: usize) -> Result<Vec<f32>, String> {
        let place = self.take(name, &[count])?;
        let vector = place.vector(self.map, count);
        let vector = vector.map_err(|error| format!("`{name}`: {error}"))?;
        match vector.iter().all(|one| one.is_finite()) {
            true => Ok(vector),
            false => Err(format!("`{name}` holds what is no number")),
        }
    }
}

/// The number the file gives for `key` of its kind, if any.
fn number(content: &Content, key: &str) -> Result<Option<usize>, String> {
    let Some(value) = content.metadata.get(&format!("{KIND}.{key}")) else {
        return Ok(None);
    };
    let value = value.to_u64().ok();
    let value = value.and_then(|value| usize::try_from(value).ok());
    value
        .map(Some)
        .ok_or_else(|| format!("its `{key}` is no count"))
}

/// That number, which a model cannot do without, and not zero.
fn count(content: &Content, key: &str) -> Result<usize, String> {
    let value = number(content, key)?.filter(|value| *value > 0);
    value.ok_or_else(|| format!("it gives no `{key}`"))
}

fn float(content: &Content, key: &str) -> Option<f32> {
    let value = content.metadata.get(&format!("{KIND}.{key}"))?;
    value.to_f32().ok().filter(|value| value.is_finite())
}

impl Shape {
    fn read(content: &Content, vocabulary: usize) -> Result<Self, String> {
        let width = count(content, "embedding_length")?;
        let heads = count(content, "attention.head_count")?;
        let key_heads = number(content, "attention.head_count_kv")?.unwrap_or(heads);
        let head = width / heads;
        if !width.is_multiple_of(heads) || head == 0 || !head.is_multiple_of(2) {
            return Err(format!("{heads} heads do not share {width} numbers"));
        }
        if key_heads == 0 || !heads.is_multiple_of(key_heads) {
            return Err(format!("{heads} heads do not share {key_heads} of keys"));
        }
        // Kinds of this shape that a plain Llama's arithmetic gets wrong.
        for (key, plain) in [
            ("rope.dimension_count", head),
            ("attention.key_length", head),
            ("attention.value_length", head),
            ("expert_count", 0),
        ] {
            let given = number(content, key)?;
            if let Some(given) = given.filter(|given| *given != plain) {
                return Err(format!("its `{key}` is {given}, where {plain} is handled"));
            }
        }
        let scaling = content.metadata.get(&format!("{KIND}.rope.scaling.type"));
        match scaling {
            None => {}
            Some(Value::String(kind)) if kind == "none" => {}
            Some(kind) => return Err(format!("its positions are scaled: {kind:?}")),
        }
        let epsilon = float(content, "attention.layer_norm_rms_epsilon");
        let context = count(content, "context_length")?;
        let window = number(content, "attention.sliding_window")?.filter(|window| *window > 0);
        Ok(Self {
            width,
            heads,
            key_heads,
            head,
            epsilon: epsilon.ok_or("it gives no `layer_norm_rms_epsilon`")?,
            vocabulary,
            // Within its window, one that slides is no other.
            context: context.min(window.unwrap_or(context)),
        })
    }
}

impl Llama {
    pub fn read(content: &Content, map: &Arc<Map>) -> Result<Self, String> {
        let kind = content.metadata.get("general.architecture");
        let kind = kind.and_then(|kind| kind.to_string().ok());
        if kind.is_none_or(|kind| kind != KIND) {
            return Err(format!(
                "it is of the kind {kind:?}, and {KIND:?} is handled"
            ));
        }
        let mut tensors = Tensors::of(content, map)?;
        let vocabulary = match tensors.left.get("token_embd.weight") {
            Some((shape, _)) => shape.first().copied().unwrap_or(0),
            None => 0,
        };
        let shape = Shape::read(content, vocabulary)?;
        let Shape { width, .. } = shape;
        let square = (width, width);
        let keys = (shape.key_heads * shape.head, width);
        let hidden = count(content, "feed_forward_length")?;

        let mut layers = Vec::new();
        for layer in 0..count(content, "block_count")? {
            let name = |part: &str| format!("blk.{layer}.{part}.weight");
            layers.push(Layer {
                before: tensors.vector(&name("attn_norm"), width)?,
                query: tensors.matrix(&name("attn_q"), square)?,
                key: tensors.matrix(&name("attn_k"), keys)?,
                value: tensors.matrix(&name("attn_v"), keys)?,
                attended: tensors.matrix(&name("attn_output"), square)?,
                after: tensors.vector(&name("ffn_norm"), width)?,
                gate: tensors.matrix(&name("ffn_gate"), (hidden, width))?,
                up: tensors.matrix(&name("ffn_up"), (hidden, width))?,
                down: tensors.matrix(&name("ffn_down"), (width, hidden))?,
            });
        }
        let norm = tensors.vector("output_norm.weight", width)?;
        let words = (vocabulary, width);
        let place = tensors.take("token_embd.weight", &[vocabulary, width])?;
        let matrix = || Matrix::new(map, place, words).map_err(|error| error.to_string());
        // Without one of its own, the output is the words' matrix again.
        let out = match tensors.left.contains_key("output.weight") {
            true => tensors.matrix("output.weight", words)?,
            false => matrix()?,
        };
        let words = matrix()?;

        let base = float(content, "rope.freq_base").unwrap_or(10_000.0);
        let pairs = shape.head / 2;
        let slower = match tensors.left.contains_key("rope_freqs.weight") {
            true => tensors.vector("rope_freqs.weight", pairs)?,
            false => vec![1.0; pairs],
        };
        let turn = |(pair, slower): (usize, f32)| {
            base.powf(-(2.0 * pair as f32) / shape.head as f32) / slower
        };
        let turns = slower.into_iter().enumerate().map(turn).collect();
        // One it does not know changes what the model says.
        if let Some(name) = tensors.left.keys().min() {
            return Err(format!("its `{name}` is not handled"));
        }
        Ok(Self {
            shape,
            words,
            layers,
            norm,
            out,
            turns,
        })
    }

    pub fn vocabulary(&self) -> usize {
        self.shape.vocabulary
    }

    pub fn context(&self) -> usize {
        self.shape.context
    }

    /// How many bytes [`Llama::memory`] takes for `tokens` tokens, if it can
    /// be counted.
    pub fn memory_size(&self, tokens: usize) -> Option<usize> {
        let Shape {
            key_heads, head, ..
        } = self.shape;
        let token = key_heads
            .checked_mul(head)?
            .checked_mul(2 * size_of::<f32>())?;
        let layers = token.checked_mul(self.layers.len())?;
        let angles = self.turns.len().checked_mul(2 * size_of::<f32>())?;
        layers.checked_add(angles)?.checked_mul(tokens)
    }

    /// Room for the keys and values of `tokens` tokens.
    pub fn memory(&self, tokens: usize) -> Memory {
        let Shape {
            key_heads, head, ..
        } = self.shape;
        let room = || vec![0f32; key_heads * tokens * head];
        let layers = self.layers.iter();
        let angles = (0..tokens).flat_map(|position| {
            let angle = move |turn: &f32| (position as f32 * turn).sin_cos();
            self.turns.iter().map(angle)
        });
        Memory {
            layers: layers.map(|_| (room(), room())).collect(),
            room: tokens,
            used: 0,
            angles: angles.collect(),
        }
    }

    /// Read `tokens` after what `memory` holds, and add them to it. The
    /// likelihood of each token to come next, as logarithms of an unknown
    /// scale, if `ask` is set, or else nothing.
    pub fn read_on(
        &self,
        memory: &mut Memory,
        tokens: &[u32],
        ask: bool,
        stop: &Stop,
    ) -> Result<Vec<f32>, Unmet> {
        let Shape {
            width,
            heads,
            key_heads,
            head,
            epsilon,
            ..
        } = self.shape;
        let (from, count) = (memory.used, tokens.len());
        if count == 0 || count > memory.room - from {
            return Err(Unmet::Broken("no room for the tokens".into()));
        }
        let turned = |row: &mut [f32], position: usize| {
            let angles = &memory.angles[position * head / 2..][..head / 2];
            for (pair, (sin, cos)) in row.chunks_exact_mut(2).zip(angles) {
                let (a, b) = (pair[0], pair[1]);
                pair[0] = a * cos - b * sin;
                pair[1] = a * sin + b * cos;
            }
        };
        let each = |matrices: &[&Matrix], x: &CpuStorage| match count {
            1 => Matrix::each_times(matrices, x),
            _ => matrices.iter().map(|matrix| matrix.times(x)).collect(),
        };
        let mut x = self.words.rows(tokens)?;
        for (layer, (keys, values)) in self.layers.iter().zip(&mut memory.layers) {
            if stop.is_due() {
                return Err(Unmet::Stopped);
            }
            let y = CpuStorage::F32(normal(&x, &layer.before, epsilon));
            let products = each(&[&layer.query, &layer.key, &layer.value], &y)?;
            let Ok([mut q, k, v]) = <[Vec<f32>; 3]>::try_from(products) else {
                return Err(Unmet::Broken("a product is missing".into()));
            };
            for (at, q) in q.chunks_exact_mut(head).enumerate() {
                turned(q, from + at / heads);
            }
            for (at, (k, v)) in k.chunks_exact(head).zip(v.chunks_exact(head)).enumerate() {
                let (row, its) = (from + at / key_heads, at % key_heads);
                let place = (its * memory.room + row) * head;
                let key = &mut keys[place..place + head];
                key.copy_from_slice(k);
                turned(key, row);
                values[place..place + head].copy_from_slice(v);
            }
            let past = Past {
                keys,
                values,
                room: memory.room,
                from,
            };
            let y = CpuStorage::F32(past.attend(&q, self.shape));
            add(&mut x, &layer.attended.times(&y)?, width);

            let y = CpuStorage::F32(normal(&x, &layer.after, epsilon));
            let products = each(&[&layer.gate, &layer.up], &y)?;
            let Ok([gate, mut up]) = <[Vec<f32>; 2]>::try_from(products) else {
                return Err(Unmet::Broken("a product is missing".into()));
            };
            activate(&mut up, &gate);
            let y = CpuStorage::F32(up);
            add(&mut x, &layer.down.times(&y)?, width);
        }
        memory.used += count;
        if !ask {
            return Ok(Vec::new());
        }
        let last = normal(&x[(count - 1) * width..], &self.norm, epsilon);
        // Some kernels take what is no number for 0: looked at before the last.
        if !last.iter().all(|one| one.is_finite()) {
            return Err(Unmet::Broken(NO_NUMBER.into()));
        }
        let likelihoods = self.out.times(&CpuStorage::F32(last))?;
        match likelihoods.iter().all(|one| one.is_finite()) {
            true => Ok(likelihoods),
            false => Err(Unmet::Broken(NO_NUMBER.into())),
        }
    }
}

/// What a model keeps of the tokens it read: the keys and values of each
/// layer.
pub struct Memory {
    layers: Vec<(Vec<f32>, Vec<f32>)>,
    room: usize,
    used: usize,
    /// The sine and cosine of each position's turns.
    angles: Vec<(f32, f32)>,
}

/// One layer's keys and values, those of a head one after another.
struct Past<'a> {
    keys: &'a [f32],
    values: &'a [f32],
    room: usize,
    /// The position of the first query's token.
    from: usize,
}

impl Past<'_> {
    /// For each token and head of `queries`, the values of the tokens up to
    /// it, weighed by how its query meets their keys.
    fn attend(&self, queries: &[f32], shape: Shape) -> Vec<f32> {
        let Shape {
            width,
            heads,
            key_heads,
            head,
            ..
        } = shape;
        let count = queries.len() / width;
        let scale = 1.0 / (head as f32).sqrt();
        let shared = heads / key_heads;
        // Head by head, so that each part is one run of memory.
        let mut met = vec![0f32; queries.len()];
        let parts = met
            .chunks_mut(count * head)
            .flat_map(|rows| rows.chunks_mut(ROWS * head))
            .collect();
        let blocks = count.div_ceil(ROWS);
        let alone = count == 1 && self.from < 16;
        share(parts, alone, |part, rows, weights| {
            let (its, block) = (part / blocks, part % blocks);
            let place = its / shared * self.room * head;
            let keys = &self.keys[place..][..self.room * head];
            let values = &self.values[place..][..self.room * head];
            for (row, out) in rows.chunks_exact_mut(head).enumerate() {
                let row = block * ROWS + row;
                let query = &queries[(row * heads + its) * head..][..head];
                let seen = self.from + row + 1;
                weigh(query, &keys[..seen * head], scale, weights);
                gather(&values[..seen * head], weights, out);
            }
        });
        if count == 1 {
            return met;
        }
        let mut out = vec![0f32; met.len()];
        for (row, out) in out.chunks_exact_mut(width).enumerate() {
            for (its, out) in out.chunks_exact_mut(head).enumerate() {
                out.copy_from_slice(&met[(its * count + row) * head..][..head]);
            }
        }
        out
    }
}

/// How much `query` is to take of each of `keys`, all together 1.
fn weigh(query: &[f32], keys: &[f32], scale: f32, weights: &mut Vec<f32>) {
    let head = query.len();
    weights.clear();
    let fours = keys.chunks_exact(4 * head);
    let rest = fours.remainder();
    for keys in fours {
        weights.extend(dots(query, keys));
    }
    for key in rest.chunks_exact(head) {
        weights.push(query.iter().zip(key).map(|(a, b)| a * b).sum());
    }
    let most = fold(weights, f32::NEG_INFINITY, |a, b| if b > a { b } else { a });
    for weight in weights.iter_mut() {
        *weight = exp((*weight - most) * scale);
    }
    let whole = 1.0 / fold(weights, 0.0, |a, b| a + b);
    for weight in weights.iter_mut() {
        *weight *= whole;
    }
}

/// Add each row of `values` to `out`, by its weight.
fn gather(values: &[f32], weights: &[f32], out: &mut [f32]) {
    let head = out.len();
    let (fours, rest) = weights.split_at(weights.len() & !3);
    let (values, last) = values.split_at(fours.len() * head);
    for (values, w) in values.chunks_exact(4 * head).zip(fours.chunks_exact(4)) {
        let (a, values) = values.split_at(head);
        let (b, values) = values.split_at(head);
        let (c, d) = values.split_at(head);
        for ((((out, a), b), c), d) in out.iter_mut().zip(a).zip(b).zip(c).zip(d) {
            *out = fused(
                *a,
                w[0],
                fused(*b, w[1], fused(*c, w[2], fused(*d, w[3], *out))),
            );
        }
    }
    for (value, w) in last.chunks_exact(head).zip(rest) {
        for (out, value) in out.iter_mut().zip(value) {
            *out += value * w;
        }
    }
}

/// How many numbers the loops below take at once: two or four of a
/// processor's vectors.
const LANES: usize = 8;

/// `query` by each of four `keys`.
#[inline(always)]
fn dots(query: &[f32], keys: &[f32]) -> [f32; 4] {
    let head = query.len();
    let (a, keys) = keys.split_at(head);
    let (b, keys) = keys.split_at(head);
    let (c, d) = keys.split_at(head);
    let mut sums = [[0f32; LANES]; 4];
    let lanes = query
        .chunks_exact(LANES)
        .zip(a.chunks_exact(LANES))
        .zip(b.chunks_exact(LANES))
        .zip(c.chunks_exact(LANES))
        .zip(d.chunks_exact(LANES));
    for ((((q, a), b), c), d) in lanes {
        for at in 0..LANES {
            sums[0][at] = fused(q[at], a[at], sums[0][at]);
            sums[1][at] = fused(q[at], b[at], sums[1][at]);
            sums[2][at] = fused(q[at], c[at], sums[2][at]);
            sums[3][at] = fused(q[at], d[at], sums[3][at]);
        }
    }
    let rest = head / LANES * LANES;
    let mut out = [0f32; 4];
    for ((out, sums), key) in out.iter_mut().zip(&sums).zip([a, b, c, d]) {
        *out = sums.iter().sum();
        for (q, k) in query[rest..].iter().zip(&key[rest..]) {
            *out += q * k;
        }
    }
    out
}

/// `a * b + c`, in one instruction where the build's processor has it:
/// without, rounding it once takes a call.
#[inline(always)]
fn fused(a: f32, b: f32, c: f32) -> f32 {
    if cfg!(any(target_arch = "aarch64", target_feature = "fma")) {
        a.mul_add(b, c)
    } else {
        a * b + c
    }
}

/// e to the `x`, to about six digits: a loop of it runs on vectors, which
/// one of the library's does not.
#[inline(always)]
fn exp(x: f32) -> f32 {
    let x = x.clamp(-87.0, 87.0);
    let n = (x * std::f32::consts::LOG2_E).round_ties_even();
    // The logarithm of 2, in two parts.
    let r = fused(n, -1.428_606_8e-6, fused(n, -0.693_145_75, x));
    let p = fused(r, 1.0 / 120.0, 1.0 / 24.0);
    let p = fused(r, fused(r, fused(r, p, 1.0 / 6.0), 0.5), 1.0);
    let p = fused(r, p, 1.0);
    p * f32::from_bits((((n as i32) + 127) << 23) as u32)
}

/// Fold `values` by `f`, on vectors.
#[inline(always)]
fn fold(values: &[f32], zero: f32, f: impl Fn(f32, f32) -> f32) -> f32 {
    let mut lanes = [zero; 2 * LANES];
    let chunks = values.chunks_exact(2 * LANES);
    let rest = chunks.remainder();
    for chunk in chunks {
        for (lane, value) in lanes.iter_mut().zip(chunk) {
            *lane = f(*lane, *value);
        }
    }
    lanes.iter().chain(rest).fold(zero, |a, b| f(a, *b))
}

/// Each row of `x` at the same strength, then by `weights`.
fn normal(x: &[f32], weights: &[f32], epsilon: f32) -> Vec<f32> {
    let width = weights.len();
    let mut out = vec![0f32; x.len()];
    let rows = out.chunks_mut(width).collect();
    share(rows, x.len() == width, |row, out, _| {
        let x = &x[row * width..][..width];
        let mut squares = [0f32; 2 * LANES];
        let chunks = x.chunks_exact(2 * LANES);
        let rest: f32 = chunks.remainder().iter().map(|x| x * x).sum();
        for chunk in chunks {
            for (sum, x) in squares.iter_mut().zip(chunk) {
                *sum = fused(*x, *x, *sum);
            }
        }
        let mean = (squares.iter().sum::<f32>() + rest) / width as f32;
        let scale = 1.0 / (mean + epsilon).sqrt();
        for ((out, x), weight) in out.iter_mut().zip(x).zip(weights) {
            *out = x * weight * scale;
        }
    });
    out
}

fn add(x: &mut [f32], more: &[f32], width: usize) {
    let alone = x.len() == width;
    share(x.chunks_mut(width).collect(), alone, |row, x, _| {
        for (x, more) in x.iter_mut().zip(&more[row * width..]) {
            *x += more;
        }
    });
}

/// `up` by what `gate` lets through (SiLU).
fn activate(up: &mut [f32], gate: &[f32]) {
    let alone = up.len() < 4 * PART;
    share(up.chunks_mut(PART).collect(), alone, |part, up, _| {
        for (up, gate) in up.iter_mut().zip(&gate[part * PART..]) {
            *up = gate * *up / (1.0 + exp(-gate));
        }
    });
}

/// Do `work` for each of `parts`, by its number, on candle's threads, or on
/// this one `alone`. Each thread has a list of its own to work with.
fn share(
    parts: Vec<&mut [f32]>,
    alone: bool,
    work: impl Fn(usize, &mut [f32], &mut Vec<f32>) + Sync,
) {
    if alone {
        let mut own = Vec::new();
        for (at, part) in parts.into_iter().enumerate() {
            work(at, part, &mut own);
        }
        return;
    }
    // Each part is one thread's: no lock waits.
    let parts: Vec<Mutex<&mut [f32]>> = parts.into_iter().map(Mutex::new).collect();
    utils::barrier_pool().execute_chunked(parts.len(), |some: Range<usize>| {
        let mut own = Vec::new();
        for at in some {
            let mut part = parts[at].lock().unwrap_or_else(PoisonError::into_inner);
            work(at, &mut part, &mut own);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn its_exponential_is_the_librarys() {
        for step in -8_700..=8_700 {
            let x = step as f32 / 100.0;
            let (ours, theirs) = (exp(x), x.exp());
            assert!(
                (ours - theirs).abs() <= 2e-5 * theirs,
                "{x}: {ours} {theirs}"
            );
        }
    }

    /// The loops over vectors are the plain sums, of any length.
    #[test]
    fn attention_is_its_definition() {
        for (head, seen) in [(2, 1), (6, 3), (8, 4), (20, 9), (64, 35)] {
            let number = |at: usize| ((at * 7919) % 199) as f32 / 100.0 - 1.0;
            let query: Vec<f32> = (0..head).map(number).collect();
            let keys: Vec<f32> = (0..head * seen).map(|at| number(at + 31)).collect();
            let values: Vec<f32> = (0..head * seen).map(|at| number(at + 77)).collect();
            let scale = 1.0 / (head as f32).sqrt();
            let (mut weights, mut out) = (Vec::new(), vec![0f32; head]);
            weigh(&query, &keys, scale, &mut weights);
            gather(&values, &weights, &mut out);

            let met = |key: &[f32]| -> f32 { query.iter().zip(key).map(|(a, b)| a * b).sum() };
            let met: Vec<f32> = keys
                .chunks(head)
                .map(|key| (met(key) * scale).exp())
                .collect();
            let whole: f32 = met.iter().sum();
            for (at, out) in out.iter().enumerate() {
                let rows = values.chunks(head).zip(&met);
                let right: f32 = rows.map(|(value, met)| value[at] * met / whole).sum();
                assert!((out - right).abs() < 1e-4, "{head} {seen}: {out} {right}");
            }
        }
    }
}
