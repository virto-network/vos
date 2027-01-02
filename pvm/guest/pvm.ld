/* Gray Paper standard-program layout: read-only data at Z_Z, read-write data
 * (including .bss, then the heap's arena) from 2*Z_Z + zone_round(|ro|), set
 * explicitly. A chip
 * program's schema comes first in the read-only data, a section of its own
 * (.vos_schema) where the agent looks for it and the ELF describes itself,
 * then the table of its attestable methods' entries (.vos_attest), the
 * roots its kernels are derived from.
 *
 * What its methods take (.vos_describe) is in the file alone: a section
 * that is not loaded, at no address, so it is in no program and moves
 * nothing that is. A reader takes 64 KiB of it at most (`MAX_LEN` of
 * `pvm/abi/src/describe.rs`, the same number), so a chip of more does not
 * link. So is the chip's name and its release (.vos_release), which
 * `pvm/abi/src/release.rs` bounds as it writes them. */

ENTRY(_start)

SECTIONS
{
    . = 0x10000;
    .vos_schema : { KEEP(*(.vos_schema)) }
    .rodata : { KEEP(*(.vos_attest)) *(.rodata .rodata.* .srodata .srodata.*) }
    . = 0x20000 + ((. - 0x10000 + 0xffff) & ~0xffff);
    /* The GOT and relocated read-only data are written at link time, so
     * they belong with the read-write data, not after .rodata. */
    .data : { *(.data .data.* .sdata .sdata.* .got .got.* .data.rel.ro .data.rel.ro.*) }
    .bss ALIGN(0x1000) : { *(.bss .bss.* .sbss .sbss.* COMMON) }
    /* The heap's arena ends the read-write data, so a program may map a
     * part of it: a derivation's programs for handlers and kernels hold
     * its start, and a workflow's machine maps the rest. */
    .vos_heap ALIGN(0x1000) (NOLOAD) : { KEEP(*(.vos_heap)) }
    /* Code has its own address space on the PVM, so its ELF address only has
     * to stay within PC-relative reach of the data. It follows the data, so a
     * large .bss (a heap arena) never overlaps it. */
    .text ALIGN(0x10000) : { *(.text .text.* .init .init.*) }

    .vos_describe 0 (INFO) : { KEEP(*(.vos_describe)) }
    ASSERT(SIZEOF(.vos_describe) <= 0x10000,
        "the chip's description (.vos_describe) is past 64 KiB: mark types no method takes #[codec(undescribed)]")
    .vos_release 0 (INFO) : { KEEP(*(.vos_release)) }

    /DISCARD/ : { *(.eh_frame .eh_frame_hdr .comment .riscv.attributes) }
}
