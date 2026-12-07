//! The shop with a heap that holds `hog`'s largest step and `fill`'s most
//! pages: what a chip pays for in every invocation, so only the tests
//! that need it install it.

vos_chip::program!(shop::shop, heap = 12 << 20);
