//! Whether the processor has all that the kernels candle picks on it need:
//! candle looks for a part of it.

/// Set to 1, each makes candle pick other kernels than it would.
const AVX2: &str = "MISTRALRS_FORCE_AVX2";
const AVX_VNNI: &str = "MISTRALRS_FORCE_AVXVNNI";

/// What the processor has.
struct Cpu {
    avx2: bool,
    fma: bool,
    avx_vnni: bool,
    /// AVX-512F and AVX-512 VNNI, by which candle picks.
    avx512: bool,
    avx512bw: bool,
}

/// An error if candle would run what this processor does not have.
pub fn check() -> Result<(), String> {
    let cpu = Cpu {
        avx2: is_x86_feature_detected!("avx2"),
        fma: is_x86_feature_detected!("fma"),
        avx_vnni: is_x86_feature_detected!("avxvnni"),
        avx512: is_x86_feature_detected!("avx512f") && is_x86_feature_detected!("avx512vnni"),
        avx512bw: is_x86_feature_detected!("avx512bw"),
    };
    let set = |name| std::env::var(name).as_deref() == Ok("1");
    match cpu.runs(set(AVX2), set(AVX_VNNI)) {
        true => Ok(()),
        false => Err(format!(
            "the processor lacks what candle's kernels for it need: start this process without \
             {AVX_VNNI}, and if it has none, with {AVX2}=1"
        )),
    }
}

impl Cpu {
    /// Whether it has what candle picks, in candle's order, with AVX2 or
    /// AVX-VNNI asked for or not.
    fn runs(&self, avx2: bool, avx_vnni: bool) -> bool {
        if avx2 {
            // Looked for in full, as is what is left at the end.
            true
        } else if !avx_vnni && self.avx512 {
            self.avx512bw
        } else if self.avx2 && (avx_vnni || self.avx_vnni) {
            self.avx_vnni && self.fma
        } else {
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_processor_has_all_of_what_is_picked_for_it() {
        let old = || Cpu {
            avx2: true,
            fma: true,
            avx_vnni: false,
            avx512: false,
            avx512bw: false,
        };
        let part = || Cpu {
            avx512: true,
            ..old()
        };
        let none = || Cpu {
            avx2: false,
            ..old()
        };
        let vnni = || Cpu {
            avx_vnni: true,
            ..old()
        };
        let whole = || Cpu {
            avx512bw: true,
            ..part()
        };
        let unfused = || Cpu {
            fma: false,
            ..vnni()
        };
        for (cpu, [plain, avx2, avx_vnni]) in [
            (none(), [true, true, true]),
            (old(), [true, true, false]),
            (vnni(), [true, true, true]),
            (unfused(), [false, true, false]),
            (part(), [false, true, false]),
            (whole(), [true, true, false]),
        ] {
            assert_eq!(cpu.runs(false, false), plain);
            assert_eq!(cpu.runs(true, false), avx2);
            assert_eq!(cpu.runs(true, true), avx2);
            assert_eq!(cpu.runs(false, true), avx_vnni);
        }
    }
}
