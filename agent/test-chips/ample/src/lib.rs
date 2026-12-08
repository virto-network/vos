//! The bounds chip with a heap past what a handler's program holds: its
//! workflows allocate from all of it, its handlers from its first 512 KiB.

vos_chip::program!(bounds::bounds, heap = 2 << 20);
