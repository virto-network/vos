//! A weight matrix in the mapped file, multiplied by candle's kernels.

use std::cell::Cell;
use std::sync::Arc;

use candle_core::quantized::k_quants::{
    BlockQ2K, BlockQ3K, BlockQ4_0, BlockQ4_1, BlockQ4K, BlockQ5_0, BlockQ5_1, BlockQ5K, BlockQ6K,
    BlockQ8_0,
};
use candle_core::quantized::{GgmlDType, GgmlType, QStorage, QTensor, QuantizedType, k_quants};
use candle_core::{CpuStorage, CustomOp1, Device, Layout, Result, Tensor, bail};
use half::f16;

use super::map::{Blocks, Map, Plain};

/// Weights that stay in the file, for candle, which only reads them.
impl<T: GgmlType + Plain> QuantizedType for Blocks<T> {
    fn dtype(&self) -> GgmlDType {
        T::DTYPE
    }

    fn matmul_t(&self, mkn: (usize, usize, usize), lhs: &[f32], dst: &mut [f32]) -> Result<()> {
        k_quants::matmul(mkn, lhs, self, dst)
    }

    fn matmul_t_f16(&self, mkn: (usize, usize, usize), lhs: &[f16], dst: &mut [f16]) -> Result<()> {
        k_quants::matmul_f16(mkn, lhs, self, dst)
    }

    fn embedding(&self, ids: &[u32], rows: usize, width: usize) -> Result<CpuStorage> {
        let blocks = width / T::BLCK_SIZE;
        let mut out = vec![0f32; ids.len() * width];
        for (&id, out) in ids.iter().zip(out.chunks_exact_mut(width)) {
            let row = id as usize;
            if row >= rows {
                bail!("token {row} of {rows}")
            }
            T::to_float(&self[row * blocks..(row + 1) * blocks], out);
        }
        Ok(CpuStorage::F32(out))
    }

    fn dequantize(&self, count: usize) -> Result<CpuStorage> {
        let mut out = vec![0f32; count];
        T::to_float(self, &mut out);
        Ok(CpuStorage::F32(out))
    }

    fn storage_size_in_bytes(&self) -> usize {
        size_of_val::<[T]>(self)
    }

    fn as_ptr(&self) -> *const u8 {
        <[T]>::as_ptr(self).cast()
    }

    fn block_size(&self) -> usize {
        T::BLCK_SIZE
    }

    fn from_float(&mut self, _: &[f32]) {
        unreachable!("weights are only read")
    }

    fn from_float_imatrix(&mut self, _: &[f32], _: &[f32], _: usize) {
        unreachable!("weights are only read")
    }

    fn size(&self) -> usize {
        self.storage_size_in_bytes()
    }
}

/// Where a tensor is in the file.
#[derive(Clone, Copy)]
pub struct Place {
    pub kind: GgmlDType,
    pub at: usize,
    pub len: usize,
}

impl Place {
    fn storage(self, map: &Arc<Map>) -> Result<QStorage> {
        fn of<T: GgmlType + Plain + 'static>(map: &Arc<Map>, place: Place) -> Option<QStorage> {
            let blocks = map.blocks::<T>(place.at, place.len)?;
            Some(QStorage::Cpu(Box::new(blocks)))
        }
        let storage = match self.kind {
            GgmlDType::F32 => of::<f32>(map, self),
            GgmlDType::F16 => of::<f16>(map, self),
            GgmlDType::Q2K => of::<BlockQ2K>(map, self),
            GgmlDType::Q3K => of::<BlockQ3K>(map, self),
            GgmlDType::Q4_0 => of::<BlockQ4_0>(map, self),
            GgmlDType::Q4_1 => of::<BlockQ4_1>(map, self),
            GgmlDType::Q4K => of::<BlockQ4K>(map, self),
            GgmlDType::Q5_0 => of::<BlockQ5_0>(map, self),
            GgmlDType::Q5_1 => of::<BlockQ5_1>(map, self),
            GgmlDType::Q5K => of::<BlockQ5K>(map, self),
            GgmlDType::Q6K => of::<BlockQ6K>(map, self),
            GgmlDType::Q8_0 => of::<BlockQ8_0>(map, self),
            kind => bail!("weights of the type {kind:?} are not handled"),
        };
        match storage {
            Some(storage) => Ok(storage),
            None => bail!("weights that are not in the file, or not aligned"),
        }
    }

    /// The numbers of the vector here.
    pub fn vector(self, map: &Arc<Map>, count: usize) -> Result<Vec<f32>> {
        let tensor = QTensor::new(self.storage(map)?, count)?;
        tensor.dequantize(&Device::Cpu)?.to_vec1()
    }
}

/// `rows` by `columns` weights.
pub struct Matrix {
    tensor: QTensor,
    columns: usize,
    map: Arc<Map>,
    /// Its bytes in the file, until their memory is given back.
    held: Cell<Option<(usize, usize)>>,
}

impl Matrix {
    /// The matrix at `place`, whose length is that of its shape.
    pub fn new(map: &Arc<Map>, place: Place, (rows, columns): (usize, usize)) -> Result<Self> {
        // Candle multiplies by a copy of these in another order, made at the
        // first product, and reads the file's no more. On x86-64 it reads
        // Q6_K from the file for each token, and the others are read there
        // where a processor has no fast kernel: they come back once.
        let arm = cfg!(target_arch = "aarch64");
        let copied = match place.kind {
            GgmlDType::Q4K => true,
            GgmlDType::Q4_0 | GgmlDType::Q5K | GgmlDType::Q6K | GgmlDType::Q8_0 => arm,
            _ => false,
        };
        Ok(Self {
            tensor: QTensor::new(place.storage(map)?, (rows, columns))?,
            columns,
            map: Arc::clone(map),
            held: Cell::new(copied.then_some((place.at, place.len))),
        })
    }

    /// Each row of `x` times this, and candle's threads at it.
    pub fn times(&self, x: &CpuStorage) -> Result<Vec<f32>> {
        let count = x.as_slice::<f32>()?.len() / self.columns;
        let layout = Layout::contiguous((count, self.columns));
        let product = self.tensor.cpu_fwd(x, &layout)?.0;
        self.release();
        floats(product)
    }

    /// One row `x` times each of `matrices`: at once, with one pass of the
    /// threads, where candle can.
    pub fn each_times(matrices: &[&Matrix], x: &CpuStorage) -> Result<Vec<Vec<f32>>> {
        let alone = |matrix: &&Matrix| matrix.times(x);
        let Some(first) = matrices.first() else {
            return Ok(Vec::new());
        };
        // Those of one type: the others go alone.
        let kind = first.tensor.dtype();
        let like = |matrix: &Matrix| matrix.tensor.dtype() == kind;
        let fused: Vec<&QTensor> = matrices
            .iter()
            .filter(|matrix| like(matrix))
            .map(|matrix| &matrix.tensor)
            .collect();
        if fused.len() < 2 || !cfg!(any(target_arch = "aarch64", target_arch = "x86_64")) {
            return matrices.iter().map(alone).collect();
        }
        let row = Tensor::from_slice(x.as_slice::<f32>()?, (1, first.columns), &Device::Cpu)?;
        let Some(products) = QTensor::gemv_fused_shared_lhs(&fused, &row)? else {
            return matrices.iter().map(alone).collect();
        };
        let mut products = products.into_iter();
        let mut next = |matrix: &&Matrix| match like(matrix).then(|| products.next()).flatten() {
            Some(product) => {
                matrix.release();
                product.flatten_all()?.to_vec1()
            }
            None => matrix.times(x),
        };
        matrices.iter().map(&mut next).collect()
    }

    /// The rows `ids`, one after another.
    pub fn rows(&self, ids: &[u32]) -> Result<Vec<f32>> {
        let ids = Tensor::from_slice(ids, ids.len(), &Device::Cpu)?;
        self.tensor.embedding(&ids)?.flatten_all()?.to_vec1()
    }

    fn release(&self) {
        if let Some((at, len)) = self.held.take() {
            self.map.release(at, len);
        }
    }
}

fn floats(storage: CpuStorage) -> Result<Vec<f32>> {
    match storage {
        CpuStorage::F32(floats) => Ok(floats),
        _ => bail!("a product that is not of floats"),
    }
}
