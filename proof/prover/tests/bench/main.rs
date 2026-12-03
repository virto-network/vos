//! The bench's guests (`vos-pvm-bench`, built by `just
//! build-bench-guests`) traced and proved: `precompile_agreement` traces
//! alone (`just gate`); `diverse_proof` and `precompile_tamper` prove, one
//! at a time (`just test-proof`).

mod diverse_proof;
mod precompile_agreement;
mod precompile_tamper;
