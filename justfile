set shell := ["nu", "-c"]

# The pinning tests write their pins under `VOS_PINS=write` and hold them
# otherwise. No recipe inherits it: the recipes that write pins (`repin`,
# `repin-proof`, `fixtures`, `conformance`, each in no tier) set it on
# their own lines, so a `VOS_PINS=write` left in the caller's environment
# cannot turn a gate's check into a rewrite.
unexport VOS_PINS

default:
    @just --list

# The gates are three tiers, `check`, `gate` and `slow`, each named for
# when it runs (README.md, "Build and test"; each recipe says what it
# runs). Outside every tier, on purpose: the pin writers (`repin`,
# `repin-proof`, `fixtures`, `conformance`, `blobs-lock`, `locks`,
# `kit-lock`, `facility-release`), the benches, what needs a PolkaJam
# testnet (`jam-testnet`, `jam-statements-testnet`, `e2e-chain`), an
# aarch64 toolchain (`repro-aarch64`), the Android SDK (`android-facility`,
# `phone`) or a release (`release`, `vendor-verifier`).

# A guest build for the PVM: the statement's target, its standard library
# built from source. Every guest and blob build sets `CARGO_INCREMENTAL` to
# 0: an incremental build, which the environment's `CARGO_INCREMENTAL=1`
# forces over the release profile, links other code, which the program ids
# and blob hashes pin and the transpiler may refuse.
guest_flags := "--target proof/statement/riscv64em-vos.json -Zjson-target-spec -Zbuild-std=core,alloc,compiler_builtins -Zbuild-std-features=compiler-builtins-mem"

# A venue guest of the workspace (`model-judge`,
# `statement-service`), built from `package` with `features`: its panic
# locations name the repository's sources from its root, and the
# registry's, the git checkouts' and the toolchain's under `/cargo` and
# `/rustc`, never this checkout's or this machine's paths, so its bytes are
# the same in every checkout (`blobs.lock`).
_venue-guest package bin features:
    let cargo = ($env.CARGO_HOME? | default ($env.HOME | path join .cargo)); \
        let sysroot = (rustc --print sysroot | str trim); \
        let remaps = [$"--remap-path-prefix=($env.PWD)/=" $"--remap-path-prefix=($cargo)=/cargo" \
        $"--remap-path-prefix=($sysroot)=/rustc"]; \
        with-env { CARGO_INCREMENTAL: "0", CARGO_ENCODED_RUSTFLAGS: ($remaps \
        | str join (char -u "1f")) } { cargo build -p {{package}} --release --features {{features}} --bin {{bin}} \
        {{guest_flags}} }

# The phone bench's two Android binaries (arm64-v8a, the NDK s4 builds
# with), the seeded one holding an x86 run's proof hashes: `tools/phone`.
phone out="target/phone":
    tools/phone/build.sh {{out}}

# Bench guests, built with the workspace's nightly for `pvm/guest`'s target.
build-bench-guests:
    with-env { CARGO_INCREMENTAL: "0" } { for guest in \
        [pvm/bench/guests/workflows pvm/bench/guests/chip pvm/bench/guests/agent pvm/bench/guests/hash-software \
        pvm/bench/guests/hash-precompile pvm/bench/guests/poseidon2 pvm/bench/guests/diverse] { do { cd $guest; \
        cargo build --release --target ../../../guest/riscv64em-vos.json } } }

# Cross-host checks that need the bench guests, and the precompile's
# agreement traced (`vos-pvm-prover`'s `bench` suite). The bench guests'
# proofs run in `test-proof`.
test-bench: build-bench-guests
    cargo test -p vos-pvm-bench
    cargo test -p vos-pvm-prover --test bench precompile_agreement::

# Machine benches: snapshots of suspended workflows, and nested invocation.
bench: build-bench-guests
    cargo run --release -p vos-pvm-bench --bin snapshots
    cargo run --release -p vos-pvm-bench --bin nesting

# The segment bench (`proof/prover/benches/segments.rs`): a kernel's run with
# precompiles cut into windows, then proved, each case in its own process
# for its peak memory. A proving run: on a host with the memory for it.
bench-segments:
    cargo bench -p vos-pvm-prover --bench segments --no-run
    cargo bench -p vos-pvm-prover --bench segments -- windows
    cargo bench -p vos-pvm-prover --bench segments -- prove

# Prover integration suites (`vos-pvm-prover`'s, and the agent's kernels
# proved, `vos-kernel-tests`'), including the soundness gates behind
# `debug-internals`, the re-runs of the test chips' kernels from their
# attests on the agent's model, the settlement window's kernel read at a
# cut and proved over its shape, the kernels' leaves and the window
# kernel's folds proved on the recursion AIR, the window's and the
# balance's whole runs folded and wrapped under format 39, their
# statements judged at the model venue against the space's anchors, the
# fixtures checked against their generator and judged in Wasm, and the
# bench's guests proved end to end and refused when tampered with.
# The repository's constants (`H_fold`, `vos-pvm-recursion`'s, and the known
# programs' ids, `vos-kernel-tests`') are recomputed with and without
# `debug-internals`, and the prover worker's throughput at
# the default window length is measured (`vos-kernel-tests`' `throughput`).
# Memory-heavy: the library, `gates` and `isa` run two tests at a time, and
# `kernel`, whose proving runs each take several GiB, one at a time: each
# of its tests (a window's up to about 9 GiB at its peak) in a process of
# its own, and `reads` (a million-row fixture held for the process's life)
# in one, as freed heap is not all returned between tests (a masked wrap
# after the balance's, the fixtures' and others' in one process passed 12
# GiB), so the recipe fits under a 12 GiB limit, e.g.
# `systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0 just test-proof`.
# They cover every admitted format, the Poseidon2-M31 segment format among
# them; the verifier's suite runs in `check` and `gate`.
# Then the masking's heavy gates (`vos-pvm-recursion`'s and `vos-pvm-device`'s
# `heavy-gates`): the
# leakage tests at a medium N (500 proofs a witness on the small circuit, 16
# on the real wrap, 64 a witness on the device segment; `LEAKAGE_N`,
# `LEAKAGE_WRAP_N` and `LEAKAGE_SEGMENT_N` set others, and `slow full` the
# full 2,000, 32 and 256), the masked acceptance above 2^16
# rows, and the wrap verifier's decode, verify and Wasm gates as the
# maximum over 12 seeds of the masked wrap (on the JAM-only host's
# `model-judge.elf`, built by `build-model-judge`, and `judge-wasm`'s blob),
# one test at a time, the device format's leakage gate (47's)
# among them. Last, the wrap files the suites wrote
# checked to be final wraps alone, and the carrier audit (`test-carriers`).
test-proof: build-test-chips build-programs build-model-judge judge-wasm build-bench-guests
    cargo test -p vos-pvm-prover --features debug-internals --lib --bins --test gates --test isa --test pool -- --test-threads=2
    cargo test -p vos-pvm-prover --test bench -- diverse_proof:: precompile_tamper:: --test-threads=1
    cargo test -p vos-kernel-tests --features debug-internals --lib --test witness_input -- --test-threads=2
    for test in (cargo test -p vos-pvm-prover --features debug-internals --test kernel -- --list --format terse \
        | lines | where {|line| $line ends-with ': test' } | each {|line| $line \
        | str replace ': test' '' }) { cargo test -p vos-pvm-prover --features debug-internals --test kernel $test -- \
        --exact --test-threads=1 }
    for test in (cargo test -p vos-kernel-tests --features debug-internals --test kernel -- --list --format terse \
        --skip reads:: | lines | where {|line| $line ends-with ': test' } | each {|line| $line \
        | str replace ': test' '' }) { cargo test -p vos-kernel-tests --features debug-internals --test kernel $test \
        -- --exact --test-threads=1 }
    cargo test -p vos-kernel-tests --features debug-internals --test kernel reads:: -- --test-threads=1
    cargo test -p vos-kernel-tests --test kernel constants:: -- --test-threads=1
    cargo test -p vos-pvm-recursion --features heavy-gates --test circuit --test recursion -- leakage heavy --test-threads=1
    cargo test -p vos-pvm-device --features heavy-gates --test device -- leakage heavy --test-threads=1
    cargo test -p vos-pvm-recursion --test recursion wrap_files:: -- --test-threads=1
    just test-carriers

# The proving gates' counts only a proving run measures, written anew
# (`VOS_PINS=write`) after a change that moves format 39: the masked
# wrap's verify gas and Wasm instructions over seeds and at the fitted
# worst shape (`proof/counts.txt`), and the node's predicate wrap
# (`node/kernel-tests/tests/counts.txt`). Under the 12 GiB limit
# `test-proof` names; in no tier, as `repin` is in none.
repin-proof: build-test-chips build-programs build-model-judge judge-wasm
    with-env { VOS_PINS: "write" } { cargo test -p vos-pvm-recursion --features heavy-gates --test recursion masked::heavy::heavy_the_verify_gates_hold_over_seeds -- --exact --test-threads=1 }
    with-env { VOS_PINS: "write" } { cargo test -p vos-kernel-tests --features debug-internals --test kernel kernel_shape::the_predicate_wraps -- --exact --test-threads=1 }
    cargo test -p vos-pvm-recursion --features heavy-gates --test recursion masked::heavy::heavy_the_verify_gates_hold_over_seeds -- --exact --test-threads=1
    cargo test -p vos-kernel-tests --features debug-internals --test kernel kernel_shape::the_predicate_wraps -- --exact --test-threads=1
    git status --porcelain -- proof/counts.txt node/kernel-tests/tests/counts.txt

# The carrier audit (`proving.md` §5's R7, `node/carrier-audit`):
# three nodes proving a read's statement with the masked prover, every
# debug output's environment set, and every carrier of the run searched for
# the proof's internals, the served rows, their keys, every value written
# and their hashes, once over wide values and once over small ones; and a
# member's credentialed calls over the node API's socket and a gateway
# over QUIC, every carrier searched for its device secret,
# its proofs' masks and its place in the tree. Its tests one at a time in
# one process, which they capture whole (its logs at every level, its
# standard error). Then a member's calls made by the light node's Tor
# client and carried by the gateway's onion in process, every carrier
# searched again; then the phone bench's lines and proofs searched for its
# member's secret. About ten minutes and 6 GiB.
test-carriers: build-test-chips build-programs
    cargo test -p vos-node --features disclosing --test carriers -- audit:: credentials:: --nocapture --test-threads=1
    cargo test -p vos-gateway --features carriers --test carriers -- --nocapture
    cargo test -p vos-phone --bins --test outputs -- --nocapture

# The golden fixtures (`proof/fixtures`) judged in Wasm, by the final
# verifier's blob built as a runtime builds it, under the PVF's semantics
# and the client's, every verdict the recorded one, as natively and on the
# JAM-only host (`vos-statement`'s fixtures test); and `vos-anchor`'s
# golden vectors computed by the blob, every digest the pinned bytes.
judge-wasm: build-wasm-blobs
    cd proof/wrap-verifier/wasm/run; cargo build --release --locked
    let run = "proof/wrap-verifier/wasm/run/target/release/vos-pvm-wrap-verifier-wasm-run"; \
        for task in [["judge" "proof/fixtures"] ["anchors"]] { for semantics in [pvf client] { \
        ^$run "proof/wrap-verifier/wasm/blob/target/wasm32-unknown-unknown/release/vos_pvm_wrap_verifier_wasm.wasm" \
        $semantics ...$task } }

# The wrap verifier's Wasm blob, built as a runtime builds it, from the
# fixed path (`_at-fixed-path`), `--locked` on its lock file (`just locks`).
build-wasm-blobs:
    just _at-fixed-path proof/wrap-verifier/wasm/blob build --release --locked

# `cargo <command>` in the workspace at `dir` (from the repository's root)
# as if the checkout were at `/tmp/vos-checkout`, a symbolic link to it held
# under a lock for the build. Cargo hashes a package outside its
# workspace's root by its absolute path into its symbols, whose order
# lays out the program's code: built from the fixed path, a guest whose
# path dependencies lie outside its workspace is the same bytes from any
# checkout. The path is part of the blobs' bytes, so it cannot move to a
# per-user directory. What keeps another user from pointing the build at
# other sources, each checked, the build refused without it: `/tmp` is
# root's and sticky, so no other user can replace or remove this user's
# link or lock there, and the kernel follows no other user's symbolic
# link in it (`fs.protected_symlinks`), so the lock cannot be redirected;
# the link, once made, is this user's and names this checkout. On a host
# with other users, a `/tmp/vos-checkout` or lock another user made (who
# builds from it, or left it) blocks this user's builds, and the recipe
# names that user; build inside a private mount namespace that binds the
# checkout at the fixed path instead.
_at-fixed-path dir command +args:
    #!/usr/bin/env nu
    let fixed = "/tmp/vos-checkout"
    let me = (^id -un | str trim)
    let tmp = (^stat -c "%U %A" /tmp | str trim)
    if $tmp !~ '^root .*[tT]$' { error make --unspanned { msg: $"/tmp is not root's and sticky: another user could replace ($fixed)" } }
    if (open --raw /proc/sys/fs/protected_symlinks | str trim) != "1" { error make --unspanned { msg: $"fs.protected_symlinks is off: another user's link could redirect ($fixed).lock" } }
    for entry in [$"($fixed).lock" $fixed] {
        if ($entry | path type) != null {
            let owner = (^stat -c %U $entry | str trim)
            if $owner != $me { error make --unspanned { msg: $"($entry) is ($owner)'s, not ($me)'s: another user builds from the fixed path on this host" } }
        }
    }
    ^flock $"($fixed).lock" just _linked-at $fixed {{dir}} {{command}} {{args}}

# `_at-fixed-path`'s build, its lock held: the link made this checkout's,
# then cargo through it.
_linked-at fixed dir command +args:
    #!/usr/bin/env nu
    let here = (^pwd -P | str trim)
    if ("{{fixed}}" | path type) not-in [null symlink] { error make --unspanned { msg: "{{fixed}} is not a symbolic link" } }
    ^ln -sfn $here {{fixed}}
    if (^stat -c %U {{fixed}} | str trim) != (^id -un | str trim) or (^readlink {{fixed}} | str trim) != $here {
        error make --unspanned { msg: $"{{fixed}} is not this user's link to ($here)" }
    }
    cd {{dir}}
    with-env { CARGO_INCREMENTAL: "0" } { ^cargo {{command}} --manifest-path {{fixed}}/{{dir}}/Cargo.toml {{args}} }

# The proof fixtures under `proof/fixtures` (`proving.md` A.6), written
# anew by their generator, `proof/prover/tests/kernel/fixtures.rs`: at a format bump,
# or a change of the AIR or a kernel's shape; a file the generator no longer
# makes is removed. `test-proof` refuses fixtures the generator does not
# make, byte for byte, and a directory holding any file but its.
fixtures:
    with-env { VOS_PINS: "write" } { cargo test -p vos-pvm-prover --test kernel fixtures::the_fixtures_are_the_generators }

# The reproducibility gate on aarch64: `vos program-id`, built for aarch64
# with the masked prover and run under qemu-user, recomputes each known
# kernel's program id from its test chip's ELF and the circuits'
# constants (`H_fold`, the wrap's root), each the repository's
# (`node/kernel-tests/src/constants.rs`, `proof/recursion/src/constants.rs`;
# the root the wrap verifier's, `proof/wrap-verifier/src/constants.rs`).
# It needs `qemu-aarch64`, an aarch64 GNU toolchain (`aarch64-linux-gnu-gcc`,
# its sysroot at `/usr/aarch64-linux-gnu`) and the toolchain's
# `aarch64-unknown-linux-gnu` target; on an ARM host, run `vos program-id` natively.
repro-aarch64: build-test-chips
    with-env { CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER: "aarch64-linux-gnu-gcc", \
        CC_aarch64_unknown_linux_gnu: "aarch64-linux-gnu-gcc", AR_aarch64_unknown_linux_gnu: "aarch64-linux-gnu-ar" } \
        { cargo build -p vos-cli --no-default-features --features prover --target aarch64-unknown-linux-gnu }
    let source = ([node/kernel-tests/src/constants.rs proof/recursion/src/constants.rs \
        proof/wrap-verifier/src/constants.rs] \
        | each {|file| open --raw $file } | str join "\n"); \
        let pinned = {|name| $source | parse --regex ("pub const " + $name + \
        ": \\[u\\d+; \\d+\\] = \\[(?<values>[^\\]]*)\\]") | get values.0 | split row "," | each {|value| $value \
        | str trim } | where {|value| $value != "" } | str join " " }; \
        let vos = {|...args| ^qemu-aarch64 -L /usr/aarch64-linux-gnu target/aarch64-unknown-linux-gnu/debug/vos \
        program-id ...$args | str trim }; for case in [[window settle WINDOW_PROGRAM] \
        [balance at_least BALANCE_PROGRAM] [kernels areas PREDICATE_PROGRAM]] { \
        let printed = (do $vos $"agent/test-chips/target/riscv64em-vos/release/($case.0).elf" $case.1); \
        if $printed != (do $pinned $case.2) { error make { msg: $"($case.2) on aarch64: ($printed)" } } }; \
        let circuits = (do $vos "--circuits" | lines); \
        let names = ($circuits | each {|line| $line | split row " " | first }); \
        if $names != [H_FOLD PREPROCESSED_ROOT_39] { error make { \
        msg: $"the circuits printed on aarch64: ($names)" } }; \
        for line in $circuits { let parts = ($line | split row " "); \
        if ($parts | skip 1 | str join " ") != (do $pinned $parts.0) { error make { \
        msg: $"($parts.0) on aarch64: ($line)" } } }; \
        print "the program ids and the circuits' constants on aarch64 are the repository's"

# The conformance vectors of Kreivo's spaces pallet and the mutation lists
# (`tools/kreivo/conformance`, `tools/kreivo/README.md` §6), written anew by the
# reference mock (`tools/kreivo`) over the golden fixtures: after a
# change of the design, the mock or the fixtures. `gate` refuses vectors
# the mock does not write.
conformance:
    with-env { VOS_PINS: "write" } { cargo test -p vos-kreivo conformance::the_vectors_are_the_generators }

# The tests run on mimalloc as the node's binary does, and as it does with
# transparent huge pages off.
export MIMALLOC_ALLOW_THP := "0"

# Formatting: the workspace's, and each crate's it excludes.
fmt-check:
    cargo fmt --all -- --check
    for manifest in (((open programs.toml | get program.crate) ++ \
        [agent/test-chips pvm/bench/guests proof/fuzz node/fuzz proof/wrap-verifier/wasm proof/kit node/gateway/demo \
        node/light/android]) | each {|dir| glob $'($dir)/**/Cargo.toml' --exclude ['**/target/**'] } | flatten \
        | where {|manifest| open --raw $manifest \
        | str contains '[package]' }) { cargo fmt --manifest-path $manifest -- --check }

# The docs: rustdoc without a warning (a broken link, a link from a public
# doc to a private item among them; the model venue's and Kreivo's mock
# with their features, vraft's with its simulator, the `sim` feature, the
# agent kernel's, a member of the guest workspace, built for the host), and
# `tools/gates/docs.nu`: `proof/SECURITY.md`'s paths exist and place every
# production crate and name every fuzz target, the docs' relative links
# resolve, every system chip has a README, `wrap.proof`'s length and the
# Stwo pin are given as they are.
doc-check:
    nu tools/gates/docs.nu
    with-env { RUSTDOCFLAGS: "-D warnings" } { cargo doc --workspace --exclude vos-light-testkit --no-deps --quiet }
    with-env { RUSTDOCFLAGS: "-D warnings" } { cargo doc -p vos-venue -p vos-kreivo --features vos-venue/model,vos-kreivo/kreivo-mock --no-deps --quiet }
    with-env { RUSTDOCFLAGS: "-D warnings" } { cargo doc -p vraft --features sim --no-deps --quiet }
    with-env { RUSTDOCFLAGS: "-D warnings" } { cargo doc --manifest-path agent/kernel/Cargo.toml --no-deps --quiet }

# The lints of every feature set the gates build: the workspace's, the
# fault build, `vos` without its defaults, the
# proof crate's debug outputs, the model venue and Kreivo's mock, the
# libraries alone where their tests turn features on, and the agent kernel
# built for the host (a member of the guest workspace). The venue crates'
# own rules (`clippy.toml` in `proof/statement`, `node/venue`,
# `tools/kreivo` and `tools/jam-dev`) ban the calls that restate an anchor
# rule.
clippy:
    cargo clippy --workspace --exclude vos-light-testkit --all-targets --quiet -- -D warnings
    cargo clippy -p vos-pvm-recursion --no-default-features --lib --quiet -- -D warnings
    cargo clippy -p merkle-crdt --no-default-features --lib --quiet -- -D warnings
    cargo clippy -p vraft --lib --quiet -- -D warnings
    cargo clippy -p vos-venue --all-targets --quiet -- -D warnings
    cargo clippy -p vos-http --all-targets --quiet -- -D warnings
    cargo clippy -p vos-light --lib --quiet -- -D warnings
    cargo clippy -p vos-cli --features faults --all-targets --quiet -- -D warnings
    cargo clippy -p vos-cli --no-default-features --all-targets --quiet -- -D warnings
    cargo clippy -p vos-pvm-prover --features debug-internals --all-targets --quiet -- -D warnings
    cargo clippy -p vos-venue --features model --all-targets --quiet -- -D warnings
    cargo clippy -p vos-kreivo --features kreivo-mock --all-targets --quiet -- -D warnings
    cargo clippy --manifest-path agent/kernel/Cargo.toml --all-targets --quiet -- -D warnings
    just clippy-prover

# The node and `vos` with the masked prover (`prover`): they build and lint
# clean.
clippy-prover:
    cargo clippy -p vos-node -p vos-cli --features vos-node/prover,vos-cli/prover --all-targets --quiet -- -D warnings
    cargo clippy -p vos-node --features chain --tests --quiet -- -D warnings


# The test chips of vos-chip, built with the workspace's nightly for
# `pvm/guest`'s target, from the fixed path: some depend on crates
# outside their workspace. The stamp it leaves (`.built`, as
# `build-programs`') is what the testkit holds the sources to: a test
# refuses guests older than their sources.
# The testkit reads the workspace's sources with `cargo metadata
# --offline`, which needs every platform's dependencies in the cache, not
# only the guest target's that the build downloads: both recipes fetch
# them before they stamp.
build-test-chips:
    for package in (cargo metadata --manifest-path agent/test-chips/Cargo.toml --no-deps --offline --format-version 1 \
        | from json | get packages.name) { just _program agent/test-chips $package }
    cd agent/test-chips; cargo fetch --locked
    touch agent/test-chips/target/riscv64em-vos/release/.built

# Where a guest program of `programs.toml` is built, its ELF named after it.
program_elf := "agent/system-chips/target/riscv64em-vos/release/"

# The agent's guest programs (`programs.toml`), each built alone in the
# agent's guest workspace (`agent/system-chips`) with the workspace's nightly
# for `pvm/guest`'s target.
build-programs:
    for program in (open programs.toml | get program) { just build-program $program.name }
    cd agent/system-chips; cargo fetch --locked
    touch agent/system-chips/target/riscv64em-vos/release/.built

# One of the agent's guest programs, alone (`_program`).
build-program package:
    if "{{package}}" not-in (open programs.toml | get program.name) { error make { msg: "{{package}} is no program of programs.toml" } }
    just _program agent/system-chips {{package}}

# Package `package` of the guest workspace `dir` built as its program, from
# the fixed path (`_at-fixed-path`), alone, its features never unified with
# another's: its library built as a binary, the crate `no_main` and alone
# given `vos_program`, under which its entry is emitted (a chip's, by
# `#[messages]`). Its ELF is named after the package. Its standard library
# is built from source, asked here and not in the workspace's configuration,
# where a chip's own `cargo test` would build its host's so too.
_program dir package:
    just _at-fixed-path {{dir}} rustc --release -p {{package}} --lib --crate-type bin \
        --target ../../pvm/guest/riscv64em-vos.json -Zbuild-std=core,alloc,compiler_builtins \
        -Zbuild-std-features=compiler-builtins-mem -- -Zcrate-attr=no_main --cfg vos_program
    let release = "{{dir}}/target/riscv64em-vos/release"; let built = ("{{package}}" | str replace -a "-" "_"); \
        if $built != "{{package}}" { cp $"($release)/($built).elf" $"($release)/{{package}}.elf" }

# The guest programs, each with its crate and its ELF (`programs.toml`).
programs:
    @open programs.toml | get program | each {|program| $"($program.name)  ($program.crate)  {{program_elf}}($program.name).elf" } | str join "\n"

# The JAM statements service's program, `statement-service.elf`.
build-statement-service: (_venue-guest "vos-statement-service" "statement-service" "pvm-guest")

# The model venue's JAM refine program, the harnesses' (`model-judge.elf`):
# it links the model judge, whose pinned program and state its input
# carries, and is deployed nowhere.
build-model-judge: (_venue-guest "vos-statement" "model-judge" "pvm-guest")

# A chip crate's own tests, by plain `cargo test` inside its guest
# workspace, as its author runs them (`vos_chip::testing`).
test-chips:
    cd agent/test-chips; cargo test --locked -p counter

# Every guest blob `blobs.lock` pins, its hash then its path from the
# repository's root: the venue's programs, the agent's guest programs
# (`programs.toml`), the wrap verifier's Wasm blobs and the test chips (the packages of
# their workspace, so an ELF another branch left in its target is none). Each is hashed with its symbols and
# relocations stripped (the toolchain's `rust-objcopy`): an out-of-tree
# workspace's symbol names hash its path dependencies' absolute paths
# (cargo's `-C metadata`), so its symbol table differs between checkouts
# while its code does not. The agent's programs, the test chips and the
# Wasm blobs, whose code that hash orders, are built from a fixed path
# (`_at-fixed-path`).
_blob-hashes:
    if ($env.CARGO_TARGET_DIR? | is-not-empty) { error make { \
        msg: "the blobs are hashed where the recipes build them: unset CARGO_TARGET_DIR" } }; \
        let fixed = ["target/riscv64em-vos/release/model-judge.elf" \
        "target/riscv64em-vos/release/statement-service.elf"] ++ (open programs.toml \
        | get program.name | each {|name| $"{{program_elf}}($name).elf" }) ++ ["proof/wrap-verifier/wasm/blob/target/wasm32-unknown-unknown/release/vos_pvm_wrap_verifier_wasm.wasm"]; \
        let chips = (cargo metadata --manifest-path agent/test-chips/Cargo.toml --no-deps --format-version 1 \
        | from json | get packages.name | sort \
        | each {|name| $"agent/test-chips/target/riscv64em-vos/release/($name).elf" }); \
        let sysroot = (rustc --print sysroot | str trim); \
        let objcopy = ($sysroot | path join lib rustlib (rustc -vV | lines | parse "host: {host}" \
        | get host.0) bin rust-objcopy); let stripped = (mktemp -t); \
        for path in ($fixed ++ $chips) { with-env { LD_LIBRARY_PATH: ($sysroot \
        | path join lib) } { ^$objcopy --strip-all $path $stripped }; \
        print $"(open --raw $stripped | hash sha256)  ($path)" }; rm $stripped

# The pinned blobs by role: `model-judge.elf` and the Wasm blob, the
# harnesses' programs, deployed nowhere, link the model judge
# (`vos-statement`'s `model-judge`, whose pinned program and state its
# input carries); `statement-service.elf`, the one deployed, links none
# (`_forbidden`'s `venue-model` rows); every other line of `blobs.lock` is an agent
# program (`programs.toml`) or a test chip, on the node side. A blob that
# joins the lock joins one of these, or fails here.
check-blob-roles:
    let judges = {|args| cargo tree ...($args | split row ' ') -e no-dev --target all -f '{p}|{f}' --prefix none | lines | any {|line| \
        let parts = ($line | str replace ' (*)' '' | split row '|'); \
        ($parts.0 | str starts-with 'vos-statement v') and ('model-judge' in ($parts.1? | default '' | split row ',')) } }; \
    for harness in ["-p vos-statement --features pvm-guest" "--manifest-path proof/wrap-verifier/wasm/blob/Cargo.toml"] { \
        if not (do $judges $harness) { error make { msg: $"cargo tree ($harness) links no model judge: a harness's blob no longer, its role changed" } } }; \
    let harnesses = [target/riscv64em-vos/release/model-judge.elf proof/wrap-verifier/wasm/blob/target/wasm32-unknown-unknown/release/vos_pvm_wrap_verifier_wasm.wasm]; \
    let deployed = [target/riscv64em-vos/release/statement-service.elf]; \
    let programs = (if ('programs.toml' | path exists) { open programs.toml | get program.name | each {|name| $"{{program_elf}}($name).elf" } } else { [] }); \
    let pinned = (open --raw blobs.lock | lines | where {|line| not ($line | str starts-with '#') and $line != '' } | each {|line| $line | split row '  ' | last }); \
    let unknown = ($pinned | where {|path| $path not-in ($harnesses ++ $deployed ++ $programs) and not ($path | str starts-with 'agent/test-chips/') }); \
    if ($unknown | is-not-empty) { error make { msg: $"blobs.lock pins blobs of no role: ($unknown | str join ', ')" } }; \
    print $"the pinned blobs by role: ($harnesses | length) harnesses' linking the model judge, ($deployed | length) deployed, ($pinned | length) in all"

# Every guest blob `blobs.lock` pins, built as `gate` builds it.
build-blobs: build-model-judge build-statement-service build-programs build-wasm-blobs build-test-chips

# `blobs.lock` written anew from the blobs as built: after a change that
# moves one, which the lock's diff then shows.
blobs-lock: build-blobs
    {{_hashed}}; $built | prepend ["# Every pinned guest blob's SHA-256, its symbols and relocations stripped," \
        "# as `just build-blobs` builds it: `just blobs-lock` writes it, `just" \
        "# check-blobs` checks it (the justfile's `_blob-hashes` says which blobs)."] | str join "\n" | $in + "\n" \
        | save -f blobs.lock

# Every pin store written anew from this tree, in dependency order, after
# a change that moves a guest, a circuit or the lock file: one command at
# a merge, where two branches' pins are never merged by hand. On a tree
# whose pins are current it changes nothing.
# 1. the guests built, and `blobs.lock` (`blobs-lock`);
# 2. the facility's release artifacts (`facility-release`);
# 3. the stock kernels' device programs, `node/light/tests/device.pins`;
# 4. the known programs' ids and the circuits' constants,
#    `node/kernel-tests/src/constants.rs` and
#    `proof/recursion/src/constants.rs` (the recursion's circuits are
#    built: minutes, and several GiB);
# 5. the golden fixtures, `proof/fixtures` (`fixtures`: it proves,
#    under the 12 GiB limit `test-proof` names), and the proving gates'
#    counts over them, `proof/counts.txt`: a statement judged
#    and refined on the JAM-only host, the one-segment masked wrap's verify
#    (the heavy gates' counts and the node's,
#    `node/kernel-tests/tests/counts.txt`, are a proving run's: `just
#    repin-proof`);
# 6. the conformance vectors over them, `tools/kreivo/conformance`
#    (`conformance`);
# 7. the lock `check-kit` builds the kit on, `proof/kit/Cargo.lock`
#    (`kit-lock`).
# Before them, the side workspaces' lock files (`locks`), which the Wasm
# blob is built on.
# The pinning tests write under `VOS_PINS=write` what moved, and are run
# again without it, so a store a write did not settle fails here. Not
# written, on purpose: the wrap verifier's own constants
# (`proof/wrap-verifier/src/constants.rs`), a venue's verifying key,
# which a circuit change moves by hand; and the fuzz targets' replay
# corpora (`proof/fuzz/replay/*.tar`, `node/fuzz/replay/*.tar`),
# which are kept, not generated. Last, the stores that moved are listed.
repin: locks blobs-lock facility-release
    with-env { VOS_PINS: "write" } { cargo test -p vos-light --test device the_stock_kernels_programs_are_pinned }
    cargo test -p vos-light --test device the_stock_kernels_programs_are_pinned
    with-env { VOS_PINS: "write" } { cargo test -p vos-pvm-recursion --test recursion constants:: -- --test-threads=1 }
    with-env { VOS_PINS: "write" } { cargo test -p vos-kernel-tests --test kernel constants:: -- --test-threads=1 }
    rustfmt --edition 2024 proof/recursion/src/constants.rs node/kernel-tests/src/constants.rs
    cargo test -p vos-pvm-recursion --test recursion constants:: -- --test-threads=1
    cargo test -p vos-kernel-tests --test kernel constants:: -- --test-threads=1
    just fixtures
    with-env { VOS_PINS: "write" } { cargo test -p vos-statement --features fixtures --test fixtures every_fixture_is_judged_on_the_jam_only_host_as_recorded -- --exact }
    with-env { VOS_PINS: "write" } { cargo test -p vos-statement-service --test service a_140_kib_extrinsic_is_read_as_the_proof -- --exact }
    with-env { VOS_PINS: "write" } { cargo test -p vos-pvm-recursion --test recursion masked::the_masked_wrap_verifies_on_the_jam_only_host -- --exact }
    just conformance
    just kit-lock
    let moved = (git status --porcelain -- blobs.lock node/light/android/release node/light/tests/device.pins \
        proof/recursion/src/constants.rs node/kernel-tests/src/constants.rs proof/fixtures \
        proof/counts.txt tools/kreivo/conformance \
        proof/kit/Cargo.lock proof/wrap-verifier/wasm/blob/Cargo.lock proof/fuzz/Cargo.lock proof/kit/tool/Cargo.lock \
        node/kernel-tests/tests/counts.txt | lines); \
        if ($moved | is-empty) { print "repin: every pin store is this tree's already" } else { print "repin: moved"; \
        $moved | each {|line| print $line }; null }

# The pinned blobs' hashes, `_blob-hashes`' lines; its failure fails the
# recipe that reads them.
_hashed := 'let hashed = (just _blob-hashes | complete); if $hashed.exit_code != 0 or ($hashed.stdout | is-empty) { print -e $hashed.stderr; error make { msg: "the guest blobs could not be hashed" } }; let built = ($hashed.stdout | lines)'

# Every pinned guest blob built and hashed, each its `blobs.lock` hash, and
# the lock naming every blob built: a change that moves a blob moves its
# line.
check-blobs: build-blobs check-blob-roles
    {{_hashed}}; let locked = (open --raw blobs.lock | lines | where {|line| not ($line | str starts-with "#") }); \
        let moved = ($built | where {|line| $line not-in $locked }); \
        let gone = ($locked | where {|line| $line not-in $built }); for line in $moved { print -e $"built: ($line)" }; \
        for line in $gone { print -e $"locked: ($line)" }; \
        if ($moved ++ $gone | is-not-empty) { error make { \
        msg: "the guest blobs are not blobs.lock's: `just repin` after a change that moves them" } }; \
        print $"every pinned guest blob is blobs.lock's: ($built | length) blobs"

# The slow fault runs: the fault build's process tests and the
# five-process fault suite.
test-faults: build-test-chips build-programs
    cargo test -p vos-cli --features faults --test processes faults::
    cargo test -p vos-cli --features faults --test fault_suite

# The onion's ports and the SSH relay's caps on the `tor` feature (arti,
# pinned exactly): clippy, of the onion's carrier audit too, which
# `test-carriers` runs, and the gateway's tests, the flood of junk proven
# calls held to the caps among them. No network: the onion's streams are
# made in process.
test-gateway-onion: build-test-chips build-programs
    cargo clippy -p vos-gateway --features tor --all-targets --quiet -- -D warnings
    cargo clippy -p vos-gateway --features carriers --test carriers --quiet -- -D warnings
    cargo test -p vos-gateway --features tor

# The light node's client over arti (`vos-light`'s `tor` feature, arti
# pinned exactly): clippy, the Tor policy, the client against an
# in-process gateway, its capture checking each connection's circuit and
# SSH key, and the personal space's flows over it. No network.
test-light-tor: build-programs
    cargo clippy -p vos-light --features tor --all-targets --quiet -- -D warnings
    cargo test -p vos-light --features tor --test tor_state
    cargo test -p vos-light --features tor --lib -- tor:: route::
    cargo clippy -p vos-light-testkit --all-targets --quiet -- -D warnings
    with-env { RUSTDOCFLAGS: "-D warnings" } { cargo doc -p vos-light-testkit --no-deps --quiet }
    cargo test -p vos-light-testkit

# The gateway's SSH port and its `vos-api` subsystem (`vos-gateway`'s
# `ssh` feature), on s4-server, a dependency built apart from the default
# workspace build. Then the demo on a local
# space (`node/gateway/demo`, outside the workspace): a headless s4 client
# enrolling, signing in and paying through the SSH port, proving with the
# device library through s4's `vos.credential` facility.
test-gateway-ssh: build-test-chips build-programs
    cargo clippy -p vos-gateway --features ssh --all-targets --quiet -- -D warnings
    cargo test -p vos-gateway --features ssh
    cargo clippy --manifest-path node/gateway/demo/Cargo.toml --all-targets --quiet -- -D warnings
    cargo test --manifest-path node/gateway/demo/Cargo.toml --lib --bins --test e2e --test home

# The `vos.credential` facility (`node/light/android`, outside the
# workspace, on s4's crates): its lints and its
# suites with the `android` feature, as the app's `:vos` process builds
# it; among them `tests/release.rs`, which holds the release artifacts it
# embeds to this tree's guests.
# Among them too, `tests/pin.rs` (every s4 revision named is one) and the
# JNI table's (every Java `native` declaration is one of `natives!`); and
# the facility's own interface's round trip on a JVM when the JDK and the
# SDK are here (`facility-contract`).
test-facility: build-programs
    cargo clippy --manifest-path node/light/android/Cargo.toml --features android,testing --all-targets --quiet -- -D warnings
    cargo test --manifest-path node/light/android/Cargo.toml --features android,testing
    just facility-contract

# The facility's own interface (`IVosPersonal`, the AAR's `src/main/aidl`)
# on a JVM: its parcelables, generated by the SDK's `aidl` beside s4's
# contract's, round-tripped through `vos_facility::personal::contract`'s
# types (`tests/jvm.rs`, on s4's harness). Skipped, and said, without the
# SDK's `aidl` or a JDK, as s4's `android-contract` needs them too.
facility-contract:
    let sdk = ($env.ANDROID_HOME? | default ($env.ANDROID_SDK_ROOT? | default "/opt/android-sdk")); \
    let java = ($env.S4_ANDROID_JAVA_HOME? | default ($env.JAVA_HOME? | default "/usr/lib/jvm/java-17-openjdk")); \
    if not (($"($sdk)/build-tools/36.1.0/aidl" | path exists) and ($"($java)/bin/javac" \
        | path exists)) { print -e $"facility-contract SKIPPED: no aidl under ($sdk) or no javac under ($java)" } else \
        { with-env { ANDROID_HOME: $sdk, JAVA_HOME: $java, ANDROID_BUILD_TOOLS_VERSION: "36.1.0" } { \
        cargo test --manifest-path node/light/android/Cargo.toml --features jvm --test jvm } }

# Pin s4 at `rev` (a full commit id) everywhere VOS names it: the
# workspace's `s4-server`, the facility's and the demo's crates (outside
# the workspace), each lockfile moved with it. The facility's
# `tests/pin.rs` fails while any two differ.
pin-s4 rev:
    if not ("{{rev}}" =~ '^[0-9a-f]{40}$') { error make { msg: "a full 40-digit commit id" } }; \
    for manifest in [Cargo.toml node/light/android/Cargo.toml node/gateway/demo/Cargo.toml] { open --raw $manifest \
        | str replace --all --regex '(git = "https://codeberg.org/Virto/s4", rev = ")[0-9a-f]{40}"' ('${1}' + \
        "{{rev}}" + '"') | save --force --raw $manifest }; \
    cargo update -p s4-server; \
    cargo update --manifest-path node/light/android/Cargo.toml -p s4-protocol -p s4-credential-contract -p s4-server; \
    cargo update --manifest-path node/gateway/demo/Cargo.toml -p s4-protocol -p s4-credential-contract -p s4-server; \
    print $"s4 pinned at {{rev}}"

# The facility's release artifacts (`node/light/android/release`) written
# anew from this tree's guests: the stock kernels' (`auth.device`,
# `owner.device`, from the credential chip), the agent kernel's program,
# linked, and the light node's local chips' packages. After a change that
# moves a guest, which `test-facility` then fails on.
facility-release: build-programs
    cargo run --manifest-path node/light/android/Cargo.toml --example release

# The facility's Android library, for s4's `-Ps4Vos` build: the facility's
# native library for ARM64 (the NDK s4 builds with, Android 11 and later),
# its `:vos` process and the personal space's screens, compiled against
# the credential contract's UI side of the s4 checkout the facility's crate
# names, and published to the local Maven repository `out`
# (`team.virto.vos:facility`). Each `native` method of its classes is
# checked against the library's exports, as s4's `android-jni` checks its
# own. It adds the toolchain's `aarch64-linux-android` target when absent.
# Then, in s4: `just android-build-vos <out>`.
android-facility out="target/android/maven":
    #!/usr/bin/env nu
    let sdk = ($env.ANDROID_HOME? | default ($env.ANDROID_SDK_ROOT? | default "/opt/android-sdk"))
    $env.ANDROID_HOME = $sdk
    $env.ANDROID_NDK_HOME = $"($sdk)/ndk/28.2.13676358"
    $env.JAVA_HOME = ($env.S4_ANDROID_JAVA_HOME? | default ($env.JAVA_HOME? | default "/usr/lib/jvm/java-17-openjdk"))
    let manifest = "node/light/android/Cargo.toml"
    let contract = (cargo metadata --manifest-path $manifest --format-version 1 | from json | get packages | where name == "s4-credential-contract" | get manifest_path.0)
    let s4 = ($contract | path dirname | path dirname)
    if not ((rustup target list --installed | lines) | any {|target| $target == "aarch64-linux-android" }) {
        rustup target add aarch64-linux-android
    }
    let jni = ("target/android/jni" | path expand)
    let out = ("{{out}}" | path expand)
    cargo ndk -t arm64-v8a -P 30 -o $jni build --manifest-path $manifest --lib --release --features android
    let nm = $"($env.ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-nm"
    let exported = (^$nm -D --defined-only $"($jni)/arm64-v8a/libvos_facility.so" | lines | each {|line| $line | split row " " | last })
    let mangle = {|name| $name | str replace --all "_" "_1" }
    mut failures = []
    mut checked = 0
    for file in (glob node/light/android/aar/src/main/java/**/*.java) {
        let source = (open --raw $file)
        let natives = ($source | parse --regex '\bnative\s+[\w<>\[\]]+\s+(?<method>\w+)\s*\(' | get method)
        if ($natives | is-empty) { continue }
        let package = ($source | parse --regex 'package\s+(?<name>[\w.]+)\s*;' | get name.0)
        let class = ($file | path parse | get stem)
        let constants = ($source | parse --regex 'static final String (?<id>\w+) = "(?<value>[^"]+)"')
        let loads = ($source | parse --regex 'System\.loadLibrary\((?<arg>[^)]*)\)' | get arg | each {|arg|
            if ($arg | str starts-with '"') { $arg | str trim --char '"' } else { $constants | where id == $arg | get -o value.0 }
        } | compact | uniq)
        if $loads != ["vos_facility"] {
            $failures = ($failures | append $"($class) declares native methods but loads ($loads | str join ', '), not vos_facility")
            continue
        }
        let prefix = $"Java_($package | split row '.' | each {|part| do $mangle $part } | str join '_')_(do $mangle $class)_"
        for method in $natives {
            $checked = $checked + 1
            if $"($prefix)(do $mangle $method)" not-in $exported {
                $failures = ($failures | append $"($class).($method) is not exported by libvos_facility.so")
            }
        }
    }
    if $checked == 0 { error make { msg: "no native methods found: the check reads nothing" } }
    if not ($failures | is-empty) {
        $failures | each {|failure| print -e $failure }
        error make { msg: $"($failures | length) JNI binding failures" }
    }
    print $"($checked) native methods bound to libvos_facility.so"
    ^$"($s4)/client/android/gradlew" -p node/light/android/aar --project-cache-dir target/android/gradle/cache $"-Ps4=($s4)" $"-PjniLibs=($jni)" $"-Prepository=($out)" testDebugUnitTest publish
    print $"team.virto.vos:facility in ($out); in s4: just android-build-vos ($out)"

# The agent kernel as a service on a local PolkaJam testnet, which it
# starts and stops: a workflow suspended in one work package and resumed in
# later ones, every read witnessed. In no tier: it needs the PolkaJam
# binaries, in POLKAJAM or the directory `testnet.nu` names by default.
jam-testnet: build-test-chips build-programs
    nu tools/jam-dev/testnet.nu

# The JAM statements service on a local PolkaJam testnet, which it starts
# and stops: deployed, a space registered and a window anchored, the golden
# fixtures' masked statements submitted with their proofs as extrinsics,
# each outcome read back, every refine's gas against the JAM-only host's.
# `nu tools/jam-dev/testnet.nu both` deploys it beside the agent kernel.
# In no tier, as `jam-testnet` is.
jam-statements-testnet: build-statement-service
    nu tools/jam-dev/testnet.nu statements

# The end to end on chain, on a local PolkaJam testnet it starts and stops
# (`testnet.nu chain`): two spaces of three nodes proving with the masked
# prover, one anchoring and submitting at the Kreivo mock, the other at the JAM
# statements service, deployed twice; statements refused where their roots are
# not anchored, a rootless one refused, and a replay once the testnet's clock
# is moved past `MaxRootAge`; every carrier of the run audited; the latency,
# gas, fees and the prover's throughput measured, written to the run's
# `record.txt`. In no tier, as `jam-testnet` is: it needs the PolkaJam
# binaries and a C compiler. About 25 minutes, one
# masked proof at a time (about 6 GiB): run it under a 12 GiB limit, e.g.
# `systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0 just e2e-chain`.
e2e-chain: build-test-chips build-programs build-statement-service
    cargo test -p vos-node --features chain --test chain --no-run
    nu tools/jam-dev/testnet.nu chain

# A plain build of `vos` carries no faults: building the fault suite's
# `vos` with the feature must not leak into it, and no workspace member
# turns the feature on for vos-node, in any build's normal or build edges
# for any target (`_forbidden`).
check-no-faults: (_forbidden "faults")
    cargo build -p vos-cli
    if ((^target/debug/vos --version) | str contains "faults") { error make { msg: "a plain build of vos injects faults" } } else { print "no faults in a plain build of vos" }


# The gates' table: by gate, each build `cargo tree <args>` resolves (its
# normal and build edges, for every target). What a gate refuses in its
# builds is read from the manifests, beside what it names: a package's
# `[package.metadata.vos]` `test-features`, each of its test-only features
# with the gates that refuse it, and `test-package`, the gates that refuse
# the package itself. A feature named there that the package does not
# define, or a gate no row builds, fails here, so a renamed feature is
# never silently passed; every package under `tools/` names the `tools`
# gate. Each package's enabled features (`{f}`) are
# compared whole, so one a feature enables through another is caught.
# `_forbidden <gate>...` resolves each build the gates name once, prints
# every feature enabled and package held, and fails on any, or when a
# build does not resolve.
_forbidden +gates:
    let untagged = (cargo metadata --no-deps --format-version 1 | from json | get packages | where {|package| ($package.manifest_path | str starts-with $"(pwd)/tools/") and ("tools" not-in ($package.metadata?.vos?."test-package"? | default [])) } | get name); \
    if ($untagged | is-not-empty) { error make { msg: $"the tools under tools/ the tools gate does not refuse: ($untagged)" } }; \
    let table = [ \
        [gate args]; \
        [faults "--workspace"] \
        [faults "-p vos-cli"] \
        [faults "-p vos-cli --features prover"] \
        [tools "-p vos-cli"] \
        [tools "-p vos-cli --features prover"] \
        [tools "-p vos-node"] \
        [tools "-p vos-node --features prover"] \
        [tools "-p vos-pvm-device"] \
        [tools "-p vos-statement-service --features pvm-guest"] \
        [venue-mock "--workspace"] \
        [venue-model "-p vos-cli"] \
        [venue-model "-p vos-cli --features prover"] \
        [venue-model "-p vos-node"] \
        [venue-model "-p vos-node --features prover"] \
        [venue-model "-p vos-statement-service --features pvm-guest"] \
        [seeded-masks "--workspace"] \
        [seeded-masks "-p vos-cli --features prover"] \
        [seeded-masks "-p vos-light"] \
        [seeded-masks "--manifest-path agent/system-chips/Cargo.toml --workspace"] \
        [seeded-masks "--manifest-path proof/fuzz/Cargo.toml --locked"] \
        [seeded-masks "--manifest-path proof/wrap-verifier/wasm/run/Cargo.toml"] \
        [seeded-masks "--manifest-path proof/wrap-verifier/wasm/blob/Cargo.toml --locked"] \
        [debug-internals "--workspace"] \
        [debug-internals "-p vos-cli --features prover"] \
        [debug-internals "-p vos-statement-service --features pvm-guest"] \
        [debug-internals "--manifest-path agent/system-chips/Cargo.toml --workspace"] \
        [debug-internals "--manifest-path proof/wrap-verifier/wasm/run/Cargo.toml"] \
        [debug-internals "--manifest-path proof/wrap-verifier/wasm/blob/Cargo.toml --locked"] \
        [test-device-format "--workspace"] \
        [test-device-format "-p vos-cli --features prover"] \
        [test-device-format "--manifest-path node/light/android/Cargo.toml --features android"] \
        [test-device-format "--manifest-path node/gateway/demo/Cargo.toml"] \
        [light-app "--manifest-path node/light/android/Cargo.toml --features android"] \
        [light-app "-p vos-light"] \
        [store-dump "-p vos-cli"] \
        [store-dump "-p vos-cli --features prover"] \
        [store-dump "-p vos-node"] \
        [store-dump "-p vos-node --features prover"] \
        [heap-peak "--workspace"] \
        [heap-peak "-p vos-cli --features prover"] \
        [heap-peak "-p vos-statement --features pvm-guest"] \
        [heap-peak "-p vos-statement-service --features pvm-guest"] \
    ]; \
    let manifests = (cargo metadata --no-deps --format-version 1 | from json | get packages); \
    let features = ($manifests | each {|package| $package.metadata?.vos?."test-features"? | default {} \
        | transpose feature gates | each {|row| { package: $package.name, feature: $row.feature, gates: $row.gates, \
        defined: ($row.feature in ($package.features | columns)) } } } | flatten); \
    let packages = ($manifests | each {|package| $package.metadata?.vos?."test-package"? | default [] \
        | each {|gate| { package: $package.name, gate: $gate } } } | flatten); \
    let known = ($table.gate | uniq); \
    let stale = ($features | where not defined | each {|row| $"($row.package) declares no feature ($row.feature)" }) \
        ++ ($features | each {|row| $row.gates | where {|gate| $gate not-in $known } | each {|gate| $"($row.package)'s ($row.feature) names no gate ($gate)" } } | flatten) \
        ++ ($packages | where {|row| $row.gate not-in $known } | each {|row| $"($row.package) names no gate ($row.gate)" }) \
        ++ ($known | where {|gate| ($features | where {|row| $gate in $row.gates } | is-empty) and ($packages | where gate == $gate | is-empty) } \
        | each {|gate| $"no manifest names a feature or package the gate ($gate) refuses" }); \
    for failure in $stale { print -e $failure }; \
    if ($stale | is-not-empty) { error make { msg: "the manifests' test features and the gates' table disagree" } }; \
    let failures = ($table | where gate in [{{gates}}] | group-by args | items {|args, rows| \
        let refused = ($features | where {|row| $row.gates | any {|gate| $gate in $rows.gate } } | get feature | uniq); \
        let barred = ($packages | where gate in $rows.gate | get package | uniq); \
        let resolved = (cargo tree ...($args | split row ' ') -e no-dev --target all -f '{p}|{f}' --prefix none | complete); \
        if $resolved.exit_code != 0 { print -e $resolved.stderr; error make { msg: $"cargo tree ($args) failed" } }; \
        let tree = ($resolved.stdout | lines | each {|line| $line | str replace ' (*)' '' | split row '|' }); \
        let held = ($tree | each {|parts| $parts.0 | split row ' ' | first }); \
        let enabled = ($tree | each {|parts| $parts.1? | default '' | split row ',' } | flatten); \
        ($refused | where {|feature| $feature in $enabled } | each {|feature| $"cargo tree ($args) enables ($feature)" }) \
        ++ ($barred | where {|package| $package in $held } | each {|package| $"cargo tree ($args) holds ($package)" }) \
    } | flatten); \
    for failure in $failures { print -e $failure }; \
    if ($failures | is-not-empty) { error make { msg: "a production build enables a forbidden feature or holds a forbidden package" } }

# The proof crate's `debug-internals` does not imply `seeded-masks`.
_seeded-masks-unimplied:
    if (open proof/prover/Cargo.toml | get features.debug-internals | any {|feature| $feature | str contains 'seeded-masks' }) { error make { msg: "debug-internals implies seeded masks" } }

# The node's binary, built with the prover, names none of the debug
# outputs' environment variables nor the instruction trace's message.
_debug-names-absent:
    cargo build -p vos-cli --features prover
    just _names-absent target/debug/vos

# `binary` names none of the debug outputs' environment variables nor the
# instruction trace's message.
_names-absent binary:
    let path = '{{binary}}'; let binary = (open --raw $path); \
        for name in [VOS_PVM_DEBUG CPU_DUMP CPU_EXPR_DUMP VOS_PROOF_PROFILE pvm-inst] { if ($binary \
        | bytes index-of ($name | into binary)) >= 0 { error make { msg: $"($path) names ($name)" } } }; \
        print $"($path) names no debug output"

# The release build of the node's binary with the prover, the release
# profile's code, scanned as `_debug-names-absent` scans the debug build.
check-release-names:
    with-env { CARGO_INCREMENTAL: "0" } { cargo build --release --locked -p vos-cli --features prover }
    just _names-absent target/release/vos

# Every `check-no-*` gate below, each build resolved once, and more of
# the table's: the model venue (`venue-mock`: `vos-venue`'s `model` and
# Kreivo's mock, `kreivo-mock`, on no normal or build edge of any
# workspace member; `venue-model`: those and `vos-statement`'s
# `model-judge` in neither the node, the `vos` binary nor the JAM
# statements service's program, which the development tools' harnesses
# link), the light node's app (`light-app`: neither the Android build nor
# the light library's own holds `vos-testkit`), and the guests' heap peak
# (`heap-peak`: `vos-statement`'s and the JAM statements service's, a
# measurement build's, in no workspace member's, the `vos` binary's with
# the prover nor the venues' guests' builds).
check-no-leaks: (_forbidden "tools" "venue-model" "venue-mock" "seeded-masks" "debug-internals" "test-device-format" "light-app" "store-dump" "heap-peak") _seeded-masks-unimplied _debug-names-absent
    print "no test seam, debug output, test device format, store dump, heap peak, model venue or development tool in a production build"

# The builds without std, for an embedded target on core and alloc
# alone, built from the toolchain's source. merkle-crdt, without its
# `std` feature. vraft, the Raft core, with and without its simulator
# (the `sim` feature). The segment's native verifier, which reads every
# admitted format: the proof crate without its `prover` feature, a
# `no_std` crate, so a `std` path fails the build. It builds for
# the same embedded target, where no dependency has std either, and for
# wasm32, the target of an on-chain verifier; the workspace's toolchain file
# installs wasm32.
# The wrap verifier, on the recursion AIR's bodies, the space's anchor
# types, and the statement's venue check over both, for the embedded
# target, for wasm32 with every nightly feature refused (their source
# builds on stable), and for the PVM
# with the standard library built from source, with the venue's JAM refine
# program, which `vos-pvm-recursion`'s wrap tests and the fixtures' and the
# end-to-end tests run on the JAM-only host: `model-judge.elf`, the
# harness's refine program, linking format 39 and accepting nothing
# without a proof; and the JAM statements service's program,
# `statement-service.elf`, which its tests run on the JAM-only host,
# refine and accumulate. The guests' bins and the Wasm blob,
# crate roots the workspace's lints do not reach, are linted here under the
# verify path's denies. Last, every guest blob checked against
# `blobs.lock` (`check-blobs`).
check-no-std:
    cargo build -p merkle-crdt --no-default-features --target thumbv7em-none-eabihf -Zbuild-std=core,alloc
    cargo build -p vraft --target thumbv7em-none-eabihf -Zbuild-std=core,alloc
    cargo build -p vraft --features sim --target thumbv7em-none-eabihf -Zbuild-std=core,alloc
    cargo build -p vos-pvm-prover --no-default-features --target thumbv7em-none-eabihf -Zbuild-std=core,alloc
    cargo build -p vos-pvm-prover --no-default-features --target wasm32-unknown-unknown
    cargo build -p vos-pvm-wrap-verifier --target thumbv7em-none-eabihf -Zbuild-std=core,alloc
    with-env { RUSTFLAGS: "-Zallow-features=" } { cargo build -p vos-pvm-wrap-verifier --target wasm32-unknown-unknown --target-dir target/no-nightly-features }
    cargo build -p vos-anchor --target thumbv7em-none-eabihf -Zbuild-std=core,alloc
    with-env { RUSTFLAGS: "-Zallow-features=" } { cargo build -p vos-anchor --target wasm32-unknown-unknown --target-dir target/no-nightly-features }
    cargo build -p vos-statement --target thumbv7em-none-eabihf -Zbuild-std=core,alloc
    with-env { RUSTFLAGS: "-Zallow-features=" } { cargo build -p vos-statement --target wasm32-unknown-unknown --target-dir target/no-nightly-features }
    just build-model-judge
    cargo clippy -p vos-statement --release --features pvm-guest --bin model-judge {{guest_flags}} --quiet -- -D warnings
    just build-statement-service
    cargo clippy -p vos-statement-service --release --features pvm-guest --bin statement-service {{guest_flags}} --quiet -- -D warnings
    cd proof/wrap-verifier/wasm/blob; cargo clippy --release --locked --quiet -- -D warnings
    just check-blobs

# The verifier kit's tool (`proof/kit/tool`, `vos-kit`, a workspace of
# its own), run from its source `--locked` on its own lock.
_kit := "cargo run --quiet --locked --manifest-path proof/kit/tool/Cargo.toml --target-dir target/kit/tool --"

# The verifier kit, which a chain's runtime vendors (Kreivo's
# `vendor/vos-verifier/`, `tools/kreivo/README.md` §2), written into `dir` by
# `vos-kit vendor`: `vos-anchor`, `vos-statement`, `vos-pvm-wrap-verifier`,
# `vos-pvm-recursion-air` and `vos-pvm-poseidon2` with concrete manifests (Stwo
# a git dependency at the pin, without default features; `pvm-guest` left
# in VOS), the golden fixtures, the conformance vectors, the tool's own
# source and a `VENDOR` file naming the commit (and the tag) and the
# tree's hash. From the working tree, or from `rev`, a tag or a commit: a
# release vendors from a tag.
vendor-verifier dir rev="":
    if "{{rev}}" == "" { {{_kit}} vendor {{dir}} } else { {{_kit}} vendor {{dir}} --rev {{rev}} }

# A vendored kit checked against the commit its `VENDOR` names: the tree's
# hash, then the kit vendored anew from that commit by that commit's own
# tool, the fixtures and the conformance vectors with it, every file
# compared; here against this checkout, a kit vendored at a commit
# accepted. A consumer runs `proof/kit/vos-sync.nu`, copied outside its
# kit, which pins VOS's repository, refuses a kit of another tag than the
# one it expects and builds and runs the tag's tool, never the kit's own:
# `scripts/vos-sync.nu vendor/vos-verifier <tag>` (`tools/kreivo/README.md`
# §2).
vos-sync dir:
    {{_kit}} sync {{dir}} --vos . --allow-untagged --scratch target/kit/scratch

# The kit as Kreivo builds it: vendored from the working tree into a
# workspace of its own (the kit's crates; the tool, its own workspace, is
# no member), built alone and `--locked` (on the kit's lockfile,
# `proof/kit/Cargo.lock`) for `wasm32v1-none` on Kreivo's stable
# toolchain (1.94.1, the target installed as Kreivo's CI installs it), no
# `std` feature, model venue (`vos-statement`'s `model-judge`) or test seam
# (the wrap verifier's `other-pins`) enabled in any crate it links;
# `vos-statement`'s `fixtures` reader built for the host. Then the tool on
# the same toolchain: its lints, and the sync check's own test
# (`proof/kit/tool/tests/check.rs`): a one-byte change in a vendored
# file refused, the kit's own tool never trusted, `VENDOR`'s tag required
# and checked.
check-kit: _kit-workspace
    cd target/kit/build; cargo +1.94.1 build --workspace --target wasm32v1-none --locked --quiet
    cd target/kit/build; let std = (cargo +1.94.1 tree --workspace -e normal --target wasm32v1-none -f '{p}|{f}' \
        --prefix none --locked | lines | where {|line| $line | split row '|' | last | split row ',' \
        | any {|feature| $feature in [std model-judge other-pins] } } | uniq); \
        if ($std | is-not-empty) { error make { msg: \
        $"std, the model venue or a test seam reaches the kit: ($std | str join ', ')" } } else { \
        print "no std feature, model venue or test seam in the kit's wasm32v1-none build" }
    cd target/kit/build; cargo +1.94.1 build -p vos-statement --features fixtures --locked --quiet
    cargo +1.94.1 clippy --manifest-path proof/kit/tool/Cargo.toml --target-dir target/kit/tool --locked --all-targets --quiet -- -D warnings
    cargo +1.94.1 test --manifest-path proof/kit/tool/Cargo.toml --target-dir target/kit/tool --locked

# The kit's lockfile, after its crates' dependencies change: VOS's own
# lockfile, pruned to what the kit links.
kit-lock: _kit-workspace
    cp Cargo.lock target/kit/build/Cargo.lock
    cd target/kit/build; cargo +1.94.1 build --workspace --target wasm32v1-none --quiet
    cp target/kit/build/Cargo.lock proof/kit/Cargo.lock

# The side workspaces' lock files, after a dependency changes: the root's
# copied in, pruned by cargo to what each workspace links, kept, then held
# to the root's (`check-locks`). The Wasm blob's (whose bytes `blobs.lock`
# pins), the prover's fuzz targets', the kit's tool's, the facility's and the
# gateway demo's; the blob's runner keeps its own, for wasmtime, a tool that
# is no part of the blob.
locks:
    for dir in [proof/wrap-verifier/wasm/blob proof/fuzz proof/kit/tool node/light/android node/gateway/demo] { cp Cargo.lock $"($dir)/Cargo.lock"; cargo metadata --manifest-path $"($dir)/Cargo.toml" --format-version 1 | ignore }
    just check-locks

# Every package of the side workspaces' lock files, its name, version and
# source, the root lock's, but each workspace's own and the tools only it
# links (`tools/gates/locks.nu`): the verifier's dependencies resolve to
# one version everywhere it is built.
check-locks:
    nu tools/gates/locks.nu

# The repository's tooling is Rust or nu: no tracked file is a script of
# another language, nor is a recipe here (`tools/gates/scripts.nu`).
check-scripts:
    nu tools/gates/scripts.nu

_kit-workspace:
    if not ((do { rustup target list --installed --toolchain 1.94.1 } | complete).stdout | lines \
        | any {|target| $target == 'wasm32v1-none' }) { \
        rustup toolchain install 1.94.1 --profile minimal --target wasm32v1-none --no-self-update }
    rm -rf target/kit/build
    {{_kit}} vendor target/kit/build/vendor/vos-verifier
    {workspace: {resolver: "3", members: (glob target/kit/build/vendor/vos-verifier/*/Cargo.toml \
        | where {|manifest| ($manifest | path dirname | path basename) != vos-kit } \
        | each {|manifest| $manifest | path dirname | path relative-to ($env.PWD | path join target/kit/build) } \
        | sort)}, profile: {dev: {debug: false}}} | to toml | save -f target/kit/build/Cargo.toml
    cp proof/kit/Cargo.lock target/kit/build/Cargo.lock

# The fuzz targets, each workspace built apart with `cargo fuzz`. The
# prover's (`proof/fuzz`): the wrap verifier on arbitrary bytes, on
# the golden wraps mutated, on format 39's layout past its header and on
# its queried parts reshaped within the layout's bounds; the statement's
# and the space's decoders and the venue's check; prove-then-verify on
# random programs; the device verifier on ingress's bytes and on the
# golden device proof mutated, under 47; the compiler's derive on ELF
# bytes; a standard program's parse and run on both backends; and the JAM
# statements service's refine on work items.
# The node's (`node/fuzz`): the node API's frame reader and operator
# envelope, and a credentialed call's decode, ingress's. A target's
# property is no panic and nothing accepted but a golden (a device proof:
# its one encoding). Each workspace's targets are its manifest's `[[bin]]`s.
# Each target's libFuzzer bounds where they are not the default's (an
# input of 256 KiB and a byte, 8 GiB, ten minutes an input): a device
# input up to an io-hash and a whole device proof (`MAX_PROOF_BYTES`), and
# an ELF as large under the memory and time derive is held to whatever the
# ELF claims: no allocation past 512 MiB, the process (its corpus of such
# ELFs and the sanitizer's quarantine among it) within 2 GiB.
_fuzz_limits := '{device_verify_bytes: [-max_len=1572896 -rss_limit_mb=8192 -timeout=600], derive_elf: [-max_len=1572896 -malloc_limit_mb=512 -rss_limit_mb=2048 -timeout=10]}'
_fuzz_default := '[-max_len=262145 -rss_limit_mb=8192 -timeout=600]'
# The fuzz builds' flags, which replace `.cargo/config.toml`'s: the host's
# `target-cpu=native`.
_fuzz_rustflags := '-C target-cpu=native'

# Each target's checked-in corpus (`replay/<target>.tar` of its workspace,
# unpacked into its `target/replay/` by `vos-pvm-fuzz-corpus`,
# `proof/corpus`) run once, every input, optimized and without a
# sanitizer: no crash, within the memory `fuzz` gives a target (a kernel's
# segments proved take about 3 GB). `cargo run --example paths` in
# `proof/fuzz` lists what each input reaches. `cargo fuzz` sets
# RUSTFLAGS, which replaces the host's `target-cpu=native`
# (`.cargo/config.toml`), so the recipes pass it again: without it the
# prover's SIMD falls back to its generic code, and one proof takes many
# minutes. `cargo fuzz` takes no `--locked`: `cargo fetch --locked` first
# refuses a lock file the build would change.
fuzz-replay:
    cd proof/fuzz; cargo fetch --locked
    cd proof/fuzz; cargo run -q --locked --manifest-path ../corpus/Cargo.toml -- unpack replay target/replay; \
        with-env { RUSTFLAGS: '{{_fuzz_rustflags}}' } { for target in (open Cargo.toml | get bin.name) { cargo fuzz run --fuzz-dir . -O -s none --target-dir target/no-sanitizer $target \
        $"target/replay/($target)" -- -runs=0 -rss_limit_mb=8192 } }
    cd node/fuzz; cargo run -q --locked --manifest-path ../../proof/corpus/Cargo.toml -- unpack replay target/replay; \
        with-env { RUSTFLAGS: '{{_fuzz_rustflags}}' } { for target in (open Cargo.toml | get bin.name) { cargo fuzz run --fuzz-dir . -O -s none --target-dir target/no-sanitizer $target \
        $"target/replay/($target)" -- -runs=0 -rss_limit_mb=8192 } }

# What each replay corpus reaches (`cargo run --example paths` in
# `proof/fuzz`), held to `proof/fuzz/reach.txt`: every verdict it
# lists for a target reached by one of the target's inputs at least, so a
# corpus that drifts off a check fails `gate`.
fuzz-reach:
    cd proof/fuzz; cargo run -q --locked --manifest-path ../corpus/Cargo.toml -- unpack replay target/replay; \
        with-env { RUSTFLAGS: '{{_fuzz_rustflags}}' } { \
        cargo run --release --locked --target-dir target/no-sanitizer --example paths -- --expect reach.txt }

# The prover's replay corpora rebuilt from the goldens (but
# `prove_verify_roundtrip`'s, whose programs need no golden): each target
# seeded (`--example seed`), fuzzed `secs` seconds from its seeds and its
# replay corpus as `just fuzz` runs it (each under `_fuzz_limits`' bounds),
# then merged (`-merge=1`) into a new replay corpus of the inputs that add
# coverage, the old one's among them.
# It writes each `replay/<target>.tar` anew (`corpus pack`: the same
# inputs, the same bytes) and marks a new archive (`git add -N`), so a
# remote run's diff carries it; `just fuzz-reach` then lists what the new
# corpus reaches.
fuzz-refresh secs="120":
    cd proof/fuzz; cargo run --release --locked --example seed
    cd proof/fuzz; cargo run -q --locked --manifest-path ../corpus/Cargo.toml -- unpack replay target/replay; \
        with-env { RUSTFLAGS: '{{_fuzz_rustflags}}' } { for target in (open Cargo.toml | get bin.name \
        | where {|target| $target != "prove_verify_roundtrip" }) { let limits = ({{_fuzz_limits}} | get -o $target \
        | default {{_fuzz_default}}); mkdir $"corpus/($target)"; \
        cargo fuzz run --fuzz-dir . -a $target $"corpus/($target)" $"target/replay/($target)" -- -max_total_time={{secs}} \
        -len_control=0 ...$limits; rm -rf $"target/merged/($target)"; mkdir $"target/merged/($target)"; \
        cargo fuzz run --fuzz-dir . -a $target $"target/merged/($target)" $"corpus/($target)" $"target/replay/($target)" -- \
        -merge=1 ...$limits; cargo run -q --locked --manifest-path ../corpus/Cargo.toml -- pack $"target/merged/($target)" $"replay/($target).tar" } }
    git add -N proof/fuzz/replay

# Each target `secs` seconds from its corpus (a minute in `slow`, five in
# `slow full`), the prover's seeded from the fixtures and the anchor's
# vectors, the checked-in corpus beside it (unpacked into
# `target/replay/`): no crash. One at a
# time; the sanitized targets with debug assertions and overflow checks
# (`-a`), the prove target optimized and without a sanitizer, its proving
# too slow under either. A target with no corpus yet (none seeded, never
# run here) starts from an empty one beside its replay.
fuzz secs="60":
    cd proof/fuzz; cargo run --release --locked --example seed
    cd proof/fuzz; cargo run -q --locked --manifest-path ../corpus/Cargo.toml -- unpack replay target/replay; \
        with-env { RUSTFLAGS: '{{_fuzz_rustflags}}' } { for target in (open Cargo.toml | get bin.name) { let limits = ({{_fuzz_limits}} | get -o $target | default {{_fuzz_default}}); \
        mkdir $"corpus/($target)"; let build = if $target == "prove_verify_roundtrip" { \
        [-O -s none --target-dir target/no-sanitizer] } else { [-a] }; \
        cargo fuzz run --fuzz-dir . ...$build $target $"corpus/($target)" $"target/replay/($target)" -- -max_total_time={{secs}} \
        -len_control=0 ...$limits } }
    cd node/fuzz; cargo run -q --locked --manifest-path ../../proof/corpus/Cargo.toml -- unpack replay target/replay; \
        with-env { RUSTFLAGS: '{{_fuzz_rustflags}}' } { for target in (open Cargo.toml | get bin.name) { let limits = {{_fuzz_default}}; \
        mkdir $"corpus/($target)"; cargo fuzz run --fuzz-dir . -a $target $"corpus/($target)" $"target/replay/($target)" -- \
        -max_total_time={{secs}} -len_control=0 ...$limits } }

# The workspace's dependencies (`deny.toml`, cargo-deny): every licence on
# the AGPL-compatible allowlist, no advisory of the RustSec database but
# those the file names with its reason, and no source but crates.io and
# the forks it lists. A crate held in two versions fails but those the
# file names with their reasons; yanked crates are warnings.
# The advisory database is fetched; without a network it is the cached one.
# Then every other workspace's graph that keeps a lock file: no advisory
# and no other source there either (the root's ignores that match nothing
# there allowed): the Wasm blob's, the prover's fuzz targets', the kit's
# tool's, the facility's and the gateway demo's (`just locks`), and the
# guest workspaces' (the system chips, the test chips, the bench
# guests). The Wasm runner's is held to its licences and sources alone:
# it pins wasmtime at the version a Polkadot client runs the blob under,
# which its measurements must match, and sc-allocator, whose advisories,
# like wasmtime's, are that client's and reach no shipped code.
# The verifier kit's (`proof/kit/Cargo.lock`) is no workspace's here:
# it is the root's pruned to what the kit links (`kit-lock`), which the
# root's check holds. The node's fuzz targets (`node/fuzz`) keep no lock:
# their graph resolves anew, as `cargo fuzz` builds it.
deny:
    cargo deny check --hide-inclusion-graph
    for manifest in ([proof/wrap-verifier/wasm/blob/Cargo.toml proof/fuzz/Cargo.toml proof/kit/tool/Cargo.toml \
        node/light/android/Cargo.toml node/gateway/demo/Cargo.toml agent/system-chips/Cargo.toml \
        agent/test-chips/Cargo.toml] \
        ++ (glob pvm/bench/guests/*/Cargo.toml --exclude ['**/target/**'] | path relative-to $env.PWD)) { \
        cargo deny --locked --manifest-path $manifest check --hide-inclusion-graph -A advisory-not-detected advisories \
        sources }
    cargo deny --locked --manifest-path proof/wrap-verifier/wasm/run/Cargo.toml check --hide-inclusion-graph licenses sources

# The device verifier built alone, ingress's build (`vos-pvm-device`
# without its `prover` feature): it builds and lints clean, and its normal
# dependencies hold neither the prover (`vos-pvm-recursion`), nor the runtime
# and its recompiler (`vos-pvm`), nor `rayon`.
check-device-verifier:
    cargo clippy -p vos-pvm-device --no-default-features --quiet -- -D warnings
    let crates = (cargo tree -p vos-pvm-device --no-default-features -e normal --prefix none \
        | lines | each {|line| $line | split row ' ' | first } | uniq); \
    let linked = ($crates | where {|name| $name in ["vos-pvm", "vos-pvm-recursion", "rayon"] }); \
    if not ($linked | is-empty) { error make { msg: $"the device verifier links ($linked | str join ', ')" } }; \
    print "the device verifier links neither the prover, nor the runtime, nor rayon"

# The layers: a package under `pvm/` has no path dependency outside
# `pvm/`, so the PVM, its compiler and what a program's derivation
# reads build and test alone; a package under `proof/` none outside `pvm/`
# and `proof/`, so the proving stack builds on the machine alone. On a
# normal, a build or a dev edge. Git and registry dependencies (the Stwo
# fork) are allowed, and listed. Every package under both is read, the
# workspaces built apart included (`cargo metadata` of each manifest).
check-layers:
    let layers = [[layer allowed]; [pvm [pvm/]] [proof [pvm/ proof/]]]; \
    let edges = ($layers | each {|layer| let manifests = (glob $"($layer.layer)/**/Cargo.toml" \
        --exclude ['**/target/**'] | where {|manifest| open --raw $manifest | str contains '[package]' }); \
        if ($manifests | is-empty) { error make { msg: $"no package under ($layer.layer)/" } }; \
        $manifests | each {|manifest| cargo metadata --no-deps --offline --format-version 1 \
        --manifest-path $manifest | from json | get packages | where manifest_path == $manifest | first } \
        | each {|package| $package.dependencies | each {|dependency| { layer: $layer.layer, \
        allowed: $layer.allowed, package: $package.name, dependency: $dependency.name, kind: ($dependency.kind \
        | default normal), path: ($dependency.path? | default "" | if ($in | is-empty) { "" } else { $in \
        | path relative-to $env.PWD }), source: ($dependency.source? | default "") } } } | flatten } | flatten); \
    let local = ($edges | where path != ""); \
    let outside = ($local | where {|edge| not ($edge.allowed | any {|prefix| $edge.path | str starts-with $prefix }) }); \
    print $"git crates allowed: ($edges | where {|edge| $edge.source | str starts-with 'git+' } | get dependency | uniq | str join ', ')"; \
    for edge in $outside { print -e $"($edge.package) -> ($edge.dependency) \(($edge.kind)\): ($edge.path) is outside ($edge.allowed | str join ' and ')" }; \
    if ($outside | is-not-empty) { error make { msg: "a package depends on a path outside its layer" } }; \
    print $"no package under pvm/ depends on a path outside it, nor one under proof/ outside pvm/ and proof/: ($edges | get package | uniq | length) packages, ($local | length) path edges"

# The live runs of reads at a cut on the agent's model, with no proving:
# the window's, the balance's and a small map's reads, re-traced, and the
# kernels' refusals, so a change of the served contract fails `gate`.
# One at a time: four at once were killed past 12 GiB. Each is named
# exactly, and the recipe fails unless every name is a test, so a renamed
# test is not skipped unseen.
reads_tests := "window_kernel::the_window_settles_at_a_cut window_kernel::a_carried_state_that_does_not_open_is_refused window_kernel::an_older_cut_is_refused window_kernel::rows_off_the_cut_are_refused balance::a_balance_is_stated_at_a_cut balance::a_commitment_that_does_not_open_is_refused reads::a_read_at_a_cut_re_runs_as_its_live_run"

test-reads: build-test-chips build-programs
    let named = ([{{reads_tests}}] | length); \
        let listed = (cargo test -p vos-kernel-tests --test kernel -- --list --exact {{reads_tests}} | lines \
        | where {|line| $line ends-with ': test' } | length); \
        if $listed != $named { error make { msg: $"test-reads names ($named) tests, of which ($listed) exist" } }
    cargo test -p vos-kernel-tests --test kernel -- --test-threads=1 --exact {{reads_tests}}

# `programs.toml` and the agent's guest workspace (`agent/system-chips`) name
# the same programs, each at its crate.
check-programs:
    let listed = (open programs.toml | get program | select name crate); \
    let built = (cargo metadata --manifest-path agent/system-chips/Cargo.toml --no-deps --offline --format-version 1 \
        | from json | get packages | each {|p| { name: $p.name, crate: ($p.manifest_path | path dirname \
        | path relative-to $env.PWD) } }); \
    let failures = ($listed | where {|p| $p not-in $built } | each {|p| $"programs.toml names ($p.name) at ($p.crate), which agent/system-chips does not build there" }) \
        ++ ($built | where {|p| $p not-in $listed } | each {|p| $"agent/system-chips builds ($p.name) at ($p.crate), which programs.toml does not name" }); \
    for failure in $failures { print -e $failure }; \
    if ($failures | is-not-empty) { error make { msg: "programs.toml and agent/system-chips differ" } }; \
    print $"programs.toml names the programs agent/system-chips builds: ($listed | length)"

# The inner loop: formatting, then the lints and the tests of the packages
# that differ from `base` and of every package depending on them
# (`tools/gates/changed.nu`), each test in nextest's `default` profile,
# which leaves the heavy binaries out. The suites that prove (the proof
# crate's but its native verifier's, the bench's, the agent's kernels' and
# the phone bench's) are left to `gate` and `slow`. The guests are built
# when a package that runs them is tested: the venues' refine programs for
# the statement's crates, the test chips and the agent's programs for the
# testkit and every package depending on it.
check base="origin/master": fmt-check
    let changed = (nu tools/gates/changed.nu {{base}} | complete); \
        if $changed.exit_code != 0 { print -e $changed.stderr; error make { msg: "check: the changed packages could not be read" } }; \
        let selected = ($changed.stdout | lines | where $it != vos-light-testkit); \
        if ($selected | is-empty) { print "check: no workspace package differs from {{base}}" } else { \
        cargo clippy ...($selected | each {|p| [-p $p] } | flatten) --all-targets --quiet -- -D warnings; \
        let tested = ($selected | where {|p| $p not-in [vos-pvm-prover vos-pvm-bench vos-kernel-tests vos-phone] }); \
        if ($tested | any {|p| $p in [vos-statement vos-statement-service] }) { \
        just build-model-judge build-statement-service }; \
        let loaders = (cargo tree --workspace -i vos-testkit -e normal,build,dev --prefix none | lines \
        | each {|line| $line | split row ' ' | first } | uniq); \
        if ($tested | any {|p| $p in $loaders }) { just build-test-chips build-programs }; \
        let features = ([[package feature]; [vos-anchor vectors] [vos-statement fixtures]] | where package in $tested \
        | each {|row| $"($row.package)/($row.feature)" }); \
        let flags = if ($features | is-empty) { [] } else { [--features ($features | str join ',')] }; \
        if ($tested | is-not-empty) { cargo nextest run --no-tests=pass ...($tested | each {|p| [-p $p] } | flatten) \
        ...$flags }; \
        if "vos-pvm-prover" in $selected { cargo nextest run -p vos-pvm-prover --test verifier } }

# A step's gate, on the whole tree: every check but the prover suites. The
# recipes it depends on, then every test binary of the workspace (nextest's
# `gate` profile) but the suites that prove; the node's crash harnesses,
# each its own harness, which nextest cannot list; the recursion AIR's
# suites that share their proofs in one process; the proof crate's library
# tests, its native verifier's and its doc tests; the guests' heap peak;
# the doc tests; a chip crate's own tests; then the suites outside the
# workspace's default build (the gateway's onion and SSH ports with the
# demo, the light node's Tor client, the `vos.credential` facility), the
# reads at a cut and the slow fault runs.
gate: fmt-check check-scripts clippy doc-check deny check-locks check-layers check-device-verifier check-programs check-no-std check-no-leaks check-no-faults check-kit fuzz-replay fuzz-reach test-bench build-test-chips build-programs
    cargo nextest run --profile gate --workspace --exclude vos-light-testkit --exclude vos-pvm-prover --exclude vos-pvm-bench --exclude vos-kernel-tests --exclude vos-phone --features vos-anchor/vectors,vos-statement/fixtures
    cargo test -p vos-node --test crash --test raft_crash --test blob_crash --test snapshot_crash --test tree_crash --test cut_crash
    cargo test -p vos-light --test crash
    cargo test -p vos-pvm-recursion --test recursion --test gates -- --test-threads=4 --skip wrap_files::
    cargo nextest run --profile gate -p vos-pvm-prover --lib --test verifier
    cargo test -p vos-pvm-prover --doc
    cargo nextest run --profile gate -p vos-statement --features heap-peak --test heap
    cargo test --workspace --exclude vos-light-testkit --exclude vos-pvm-prover --exclude vos-pvm-bench --exclude vos-pvm-recursion --exclude vos-pvm-device --exclude vos-pvm-fuzz-corpus --exclude vos-kernel-tests --exclude vos-phone --features vos-anchor/vectors,vos-statement/fixtures --doc
    just test-chips
    just test-gateway-onion
    just test-light-tor
    just test-gateway-ssh
    just test-facility
    just test-reads
    just test-faults

# The milestone tier, after `gate` (it holds the proving suites alone),
# under a 12 GiB memory cap on a host for proving, e.g.
# `systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0 just slow`:
# the prover suites and the carrier audit (`test-proof`), the release
# binary's scan and the fuzz targets.
# `medium`: the leakage tests at their medium N and the fuzz targets a
# minute each; `full`, before a release: the leakage tests at their full N
# (2,000 proofs a witness on the small circuit, 32 on the real wrap, 256 a
# witness on the device segment) and five minutes a target.
# Its builds may take `CARGO_BUILD_JOBS` 8 to 12: the proving tests keep
# their own thread limits.
slow mode="medium":
    if "{{mode}}" not-in [medium full] { error make { msg: "slow takes `medium` or `full`" } }
    if "{{mode}}" == "full" { with-env { LEAKAGE_N: "2000", LEAKAGE_WRAP_N: "32", LEAKAGE_SEGMENT_N: "256" } { just test-proof } } else { just test-proof }
    just check-release-names
    just fuzz (if "{{mode}}" == "full" { 300 } else { 60 })

# The static x86-64 builds the scale test deploys (`tools/scale`): `vos`
# and `vos-scale` for musl, from the lock file, each built alone so the
# harness's dependencies never unify into the node's. Not incremental: the
# release profile's code, as shipped.
release:
    with-env { CARGO_INCREMENTAL: "0" } { cargo build --release --locked --target x86_64-unknown-linux-musl -p vos-cli }
    with-env { CARGO_INCREMENTAL: "0" } { cargo build --release --locked --target x86_64-unknown-linux-musl -p vos-scale }
    just _names-absent target/x86_64-unknown-linux-musl/release/vos

# Use the repository's hooks, which run only once this sets them:
# `fmt-check` before a commit, `check` before a push of HEAD from a tree
# that is HEAD alone (`.githooks/pre-push`).
install-hooks:
    git config core.hooksPath .githooks
