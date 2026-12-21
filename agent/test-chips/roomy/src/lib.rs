//! The kernels' chip with a heap past what a kernel's program holds: its
//! kernels are laid out as the default build's, its workflows' heap is
//! larger.

vos_chip::program!(kernels::kernels, heap = 4 << 20);
