//! The shop with a heap past what a workflow may write: none of its
//! workflows may start.

vos_chip::program!(shop, heap = 17 << 20);
