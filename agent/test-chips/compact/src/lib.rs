//! The shop with a heap that fits what a JAM service's agent may run: an
//! upgrade of the default-heap shop on JAM.

vos_chip::program!(shop::shop, heap = 640 << 10);
