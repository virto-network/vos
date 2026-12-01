set shell := ["nu", "-c"]

# The pinning tests write their pins under `VOS_PINS=write` and hold them
# otherwise. No recipe inherits it: the recipes that write pins (`repin`,
# `repin-proof`, `fixtures`, each in no tier) set it on their own lines, so
# a `VOS_PINS=write` left in the caller's environment cannot turn a gate's
# check into a rewrite.
unexport VOS_PINS

default:
    @just --list

# The gates are three tiers, `check`, `gate` and `slow`, each named for
# when it runs (README.md, "Building and the gates"; each recipe says what
# it runs). Outside every tier, on purpose: the pin writers (`repin`,
# `repin-proof`, `fixtures`, `blobs-lock`, `locks`, `kit-lock`), the
# benches and a release of the verifier kit (`vendor-verifier`).

# A guest build for the PVM: the statement's target, its standard library
# built from source. Every guest and blob build sets `CARGO_INCREMENTAL` to
# 0: an incremental build, which the environment's `CARGO_INCREMENTAL=1`
# forces over the release profile, links other code, which the program ids
# and blob hashes pin and the transpiler may refuse.
guest_flags := "--target pvm/proof/statement/riscv64em-vos.json -Zjson-target-spec -Zbuild-std=core,alloc,compiler_builtins -Zbuild-std-features=compiler-builtins-mem"

# A venue guest of the workspace (`final-verify`,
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

# Bench guests, built with the workspace's nightly for `pvm/guest`'s target.
build-bench-guests:
    with-env { CARGO_INCREMENTAL: "0" } { for guest in \
        [pvm/bench/guests/workflows pvm/bench/guests/actor pvm/bench/guests/agent pvm/bench/guests/hash-software \
        pvm/bench/guests/hash-precompile pvm/bench/guests/poseidon2 pvm/bench/guests/diverse] { do { cd $guest; \
        cargo build --release --target ../../../guest/riscv64em-vos.json } } }

# Cross-host checks that need the bench guests. The bench tests that prove
# run in `test-bench-proof`.
test-bench: build-bench-guests
    cargo test -p vos-pvm-bench

# Bench tests that prove end to end, one at a time. Memory-heavy.
test-bench-proof: build-bench-guests
    cargo test -p vos-pvm-bench --features prove --test diverse_proof --test precompile_tamper -- --test-threads=1

# Machine benches: snapshots of suspended workflows, and nested invocation.
bench: build-bench-guests
    cargo run --release -p vos-pvm-bench --bin snapshots
    cargo run --release -p vos-pvm-bench --bin nesting

# The segment bench (`pvm/proof/benches/segments.rs`): a kernel's run with
# precompiles cut into windows, then proved, each case in its own process
# for its peak memory. A proving run: on a host with the memory for it.
bench-segments:
    cargo bench -p vos-pvm-proof --bench segments --no-run
    cargo bench -p vos-pvm-proof --bench segments -- windows
    cargo bench -p vos-pvm-proof --bench segments -- prove

# Prover integration suites, including the soundness gates behind
# `debug-internals`, the Poseidon2-M31 kernel's leaves on the recursion
# AIR, program identity, the recursion's seams, and the fixtures checked
# against their generator and judged in Wasm. The circuits' constants
# (`pvm/proof/src/constants.rs`) are recomputed with and without
# `debug-internals`.
# Memory-heavy: the library, `gates` and `isa` run two tests at a time, and
# `kernel`, whose proving runs each take several GiB, one at a time: each
# of its tests in a process of its own, as freed heap is not all returned
# between tests, so the recipe fits under a 12 GiB limit, e.g.
# `systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0 just test-proof`.
# They cover every admitted format, the Poseidon2-M31 segment format among
# them; the verifier's suite runs in `check` and `gate`.
# Then the masking's heavy gates (`vos-pvm-recair`'s and `vos-pvm-device`'s
# `heavy-gates`): the
# leakage tests at a medium N (500 proofs a witness on the small circuit, 16
# on the real wrap, 64 a witness on the device segment; `LEAKAGE_N`,
# `LEAKAGE_WRAP_N` and `LEAKAGE_SEGMENT_N` set others, and `slow full` the
# full 2,000, 32 and 256), the masked acceptance above 2^16
# rows, and the final verifier's decode, verify and Wasm gates as the
# maximum over 12 seeds of the masked wrap (on the JAM-only host's
# `final-verify.elf`, built by `build-final-verify`, and `judge-wasm`'s blob),
# one test at a time, the device format's leakage gate (47's)
# among them. Last, the wrap files the suites wrote
# checked to be final wraps alone.
test-proof: build-final-verify judge-wasm
    cargo test -p vos-pvm-proof --features debug-internals --lib --bins --test gates --test isa --test pool -- --test-threads=2
    for test in (cargo test -p vos-pvm-proof --features debug-internals --test kernel -- --list --format terse \
        | lines | where {|line| $line ends-with ': test' } | each {|line| $line \
        | str replace ': test' '' }) { cargo test -p vos-pvm-proof --features debug-internals --test kernel $test -- \
        --exact --test-threads=1 }
    cargo test -p vos-pvm-proof --test kernel constants:: -- --test-threads=1
    cargo test -p vos-pvm-recair --features heavy-gates --test circuit --test recursion -- leakage heavy --test-threads=1
    cargo test -p vos-pvm-device --features heavy-gates --test device -- leakage heavy --test-threads=1
    cargo test -p vos-pvm-recair --test recursion wrap_files:: -- --test-threads=1

# The proving gates' counts only a proving run measures, written anew
# (`VOS_PINS=write`) after a change that moves format 39: the masked
# wrap's verify gas and Wasm instructions over seeds and at the fitted
# worst shape (`pvm/proof/counts.txt`). Under the 12 GiB limit
# `test-proof` names; in no tier, as `repin` is in none.
repin-proof: build-final-verify judge-wasm
    with-env { VOS_PINS: "write" } { cargo test -p vos-pvm-recair --features heavy-gates --test recursion masked::heavy::heavy_the_verify_gates_hold_over_seeds -- --exact --test-threads=1 }
    cargo test -p vos-pvm-recair --features heavy-gates --test recursion masked::heavy::heavy_the_verify_gates_hold_over_seeds -- --exact --test-threads=1
    git status --porcelain -- pvm/proof/counts.txt

# The golden fixtures (`pvm/proof/fixtures`) judged in Wasm, by the final
# verifier's blob built as a runtime builds it, under the PVF's semantics
# and the client's, every verdict the recorded one, as natively and on the
# JAM-only host (`vos-statement`'s fixtures test); and `vos-anchor`'s
# golden vectors computed by the blob, every digest the pinned bytes.
judge-wasm: build-wasm-blobs
    cd pvm/proof/final-verifier/wasm/run; cargo build --release --locked
    let run = "pvm/proof/final-verifier/wasm/run/target/release/vos-pvm-final-verifier-wasm-run"; \
        for task in [["judge" "pvm/proof/fixtures"] ["anchors"]] { for semantics in [pvf client] { \
        ^$run "pvm/proof/final-verifier/wasm/blob/target/wasm32-unknown-unknown/release/vos_pvm_final_verifier_wasm.wasm" \
        $semantics ...$task } }

# The final verifier's Wasm blob, built as a runtime builds it, from the
# fixed path (`_at-fixed-path`), `--locked` on its lock file (`just locks`).
build-wasm-blobs:
    just _at-fixed-path pvm/proof/final-verifier/wasm/blob --release --locked

# `cargo build` of the workspace at `dir` (from the repository's root) as
# if the checkout were at `/tmp/vos-checkout`, a symbolic link to it held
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
_at-fixed-path dir +args:
    #!/usr/bin/env bash
    set -euo pipefail
    fixed=/tmp/vos-checkout
    me=$(id -un)
    here=$(pwd -P)
    if [ "$(stat -c %U /tmp)" != root ] || [ ! -k /tmp ]; then echo "/tmp is not root's and sticky: another user could replace $fixed" >&2; exit 1; fi
    if [ "$(cat /proc/sys/fs/protected_symlinks)" != 1 ]; then echo "fs.protected_symlinks is off: another user's link could redirect $fixed.lock" >&2; exit 1; fi
    for entry in "$fixed.lock" "$fixed"; do
        if [ -e "$entry" ] || [ -L "$entry" ]; then
            owner=$(stat -c %U "$entry")
            if [ "$owner" != "$me" ]; then echo "$entry is $owner's, not $me's: another user builds from the fixed path on this host" >&2; exit 1; fi
        fi
    done
    exec 9>>"$fixed.lock"
    flock 9
    if [ -e "$fixed" ] && [ ! -L "$fixed" ]; then echo "$fixed is not a symbolic link" >&2; exit 1; fi
    ln -sfn "$here" "$fixed"
    if [ "$(stat -c %U "$fixed")" != "$me" ] || [ "$(readlink "$fixed")" != "$here" ]; then echo "$fixed is not this user's link to $here" >&2; exit 1; fi
    cd "{{dir}}"
    CARGO_INCREMENTAL=0 cargo build --manifest-path "$fixed/{{dir}}/Cargo.toml" {{args}}

# The proof fixtures under `pvm/proof/fixtures` (`proving.md` A.6), written
# anew by their generator, `pvm/proof/tests/kernel/fixtures.rs`: at a format bump,
# or a change of the AIR or a kernel's shape; a file the generator no longer
# makes is removed. `test-proof` refuses fixtures the generator does not
# make, byte for byte, and a directory holding any file but its.
fixtures:
    with-env { VOS_PINS: "write" } { cargo test -p vos-pvm-proof --test kernel fixtures::the_fixtures_are_the_generators }

# Formatting: the workspace's, and each crate's it excludes.
fmt-check:
    cargo fmt --all -- --check
    for manifest in ([pvm/bench/guests pvm/proof/fuzz pvm/proof/final-verifier/wasm] | each {|dir| glob $'($dir)/**/Cargo.toml' --exclude ['**/target/**'] } | flatten \
        | where {|manifest| open --raw $manifest \
        | str contains '[package]' }) { cargo fmt --manifest-path $manifest -- --check }

# The docs: rustdoc without a warning (a broken link, a link from a public
# doc to a private item among them; vraft's with its simulator too, the
# `sim` feature), and `tools/gates/docs.nu`: the audit map's paths exist
# and name every production source, SECURITY.md names every fuzz target,
# the docs' relative links resolve, `wrap.proof`'s length and the Stwo
# pin are given as they are.
doc-check:
    nu tools/gates/docs.nu
    with-env { RUSTDOCFLAGS: "-D warnings" } { cargo doc --workspace --no-deps --quiet }
    with-env { RUSTDOCFLAGS: "-D warnings" } { cargo doc -p vraft --features sim --no-deps --quiet }

# The lints of every feature set the gates build: the workspace's, the
# bench's proving tests, the proof crate's debug outputs, and the libraries
# alone where their tests turn features on. The venue crates' own rules
# (`pvm/proof/statement/clippy.toml`) ban the calls that restate an anchor
# rule.
clippy:
    cargo clippy --workspace --all-targets --quiet -- -D warnings
    cargo clippy -p vos-pvm-recair --no-default-features --lib --quiet -- -D warnings
    cargo clippy -p merkle-crdt --no-default-features --lib --quiet -- -D warnings
    cargo clippy -p vraft --lib --quiet -- -D warnings
    cargo clippy -p vos-pvm-bench --features prove --all-targets --quiet -- -D warnings
    cargo clippy -p vos-pvm-proof --features debug-internals --all-targets --quiet -- -D warnings

# The JAM statements service's program, `statement-service.elf`.
build-statement-service: (_venue-guest "vos-statement-service" "statement-service" "pvm-guest")

# The model venue's JAM refine program, the harnesses' (`final-verify.elf`):
# it links the model judge, whose pinned program and state its input
# carries, and is deployed nowhere.
build-final-verify: (_venue-guest "vos-statement" "final-verify" "pvm-guest")

# Every guest blob `blobs.lock` pins, its hash then its path from the
# repository's root: the venue's programs and the final verifier's Wasm
# blob. Each is hashed with its symbols and relocations stripped (the
# toolchain's `rust-objcopy`): an out-of-tree workspace's symbol names hash
# its path dependencies' absolute paths (cargo's `-C metadata`), so its
# symbol table differs between checkouts while its code does not. The Wasm
# blob, whose code that hash orders, is built from a fixed path
# (`_at-fixed-path`).
_blob-hashes:
    if ($env.CARGO_TARGET_DIR? | is-not-empty) { error make { \
        msg: "the blobs are hashed where the recipes build them: unset CARGO_TARGET_DIR" } }; \
        let fixed = ["target/riscv64em-vos/release/final-verify.elf" \
        "target/riscv64em-vos/release/statement-service.elf" \
        "pvm/proof/final-verifier/wasm/blob/target/wasm32-unknown-unknown/release/vos_pvm_final_verifier_wasm.wasm"]; \
        let sysroot = (rustc --print sysroot | str trim); \
        let objcopy = ($sysroot | path join lib rustlib (rustc -vV | lines | parse "host: {host}" \
        | get host.0) bin rust-objcopy); let stripped = (mktemp -t); \
        for path in $fixed { with-env { LD_LIBRARY_PATH: ($sysroot \
        | path join lib) } { ^$objcopy --strip-all $path $stripped }; \
        print $"(open --raw $stripped | hash sha256)  ($path)" }; rm $stripped

# The pinned blobs by role: `final-verify.elf` and the Wasm blob, the
# harnesses' programs, deployed nowhere, link the model judge
# (`vos-statement`'s `model-judge`, whose pinned program and state its
# input carries); `statement-service.elf`, the one deployed, links none
# (`_forbidden`'s `venue-model` rows); every other line of `blobs.lock` is an agent
# program (`programs.toml`) or a test actor, on the node side. A blob that
# joins the lock joins one of these, or fails here.
check-blob-roles:
    let judges = {|args| cargo tree ...($args | split row ' ') -e no-dev --target all -f '{p}|{f}' --prefix none | lines | any {|line| \
        let parts = ($line | str replace ' (*)' '' | split row '|'); \
        ($parts.0 | str starts-with 'vos-statement v') and ('model-judge' in ($parts.1? | default '' | split row ',')) } }; \
    for harness in ["-p vos-statement --features pvm-guest" "--manifest-path pvm/proof/final-verifier/wasm/blob/Cargo.toml"] { \
        if not (do $judges $harness) { error make { msg: $"cargo tree ($harness) links no model judge: a harness's blob no longer, its role changed" } } }; \
    let harnesses = [target/riscv64em-vos/release/final-verify.elf pvm/proof/final-verifier/wasm/blob/target/wasm32-unknown-unknown/release/vos_pvm_final_verifier_wasm.wasm]; \
    let deployed = [target/riscv64em-vos/release/statement-service.elf]; \
    let programs = (if ('programs.toml' | path exists) { open programs.toml | get program.elf } else { [] }); \
    let pinned = (open --raw blobs.lock | lines | where {|line| not ($line | str starts-with '#') and $line != '' } | each {|line| $line | split row '  ' | last }); \
    let unknown = ($pinned | where {|path| $path not-in ($harnesses ++ $deployed ++ $programs) and not ($path | str starts-with 'agent/test-actors/') }); \
    if ($unknown | is-not-empty) { error make { msg: $"blobs.lock pins blobs of no role: ($unknown | str join ', ')" } }; \
    print $"the pinned blobs by role: ($harnesses | length) harnesses' linking the model judge, ($deployed | length) deployed, ($pinned | length) in all"

# Every guest blob `blobs.lock` pins, built as `gate` builds it.
build-blobs: build-final-verify build-statement-service build-wasm-blobs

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
# 2. the circuits' constants, `pvm/proof/src/constants.rs` (the
#    recursion's circuits are built: minutes, and several GiB);
# 3. the golden fixtures, `pvm/proof/fixtures` (`fixtures`: it proves,
#    under the 12 GiB limit `test-proof` names), and the proving gates'
#    counts over them, `pvm/proof/counts.txt`: a statement judged
#    and refined on the JAM-only host, the one-segment masked wrap's verify
#    (the heavy gates' counts are a proving run's: `just repin-proof`);
# 4. the lock `check-kit` builds the kit on, `pvm/proof/kit/Cargo.lock`
#    (`kit-lock`).
# The known programs' ids in `pvm/proof/src/constants.rs` and the
# conformance vectors the kit carries (`tools/kreivo/conformance`) are
# the node side's to write, from the test actors and the reference mock.
# Before them, the side workspaces' lock files (`locks`), which the Wasm
# blob is built on.
# The pinning tests write under `VOS_PINS=write` what moved, and are run
# again without it, so a store a write did not settle fails here. Not
# written, on purpose: the final verifier's own constants
# (`pvm/proof/final-verifier/src/constants.rs`), a venue's verifying key,
# which a circuit change moves by hand; and the fuzz targets' replay
# corpora (`pvm/proof/fuzz/replay/*.tar`), which are kept, not
# generated. Last, the stores that moved are listed.
repin: locks blobs-lock
    with-env { VOS_PINS: "write" } { cargo test -p vos-pvm-proof --test kernel constants:: -- --test-threads=1 }
    rustfmt --edition 2024 pvm/proof/src/constants.rs
    cargo test -p vos-pvm-proof --test kernel constants:: -- --test-threads=1
    just fixtures
    with-env { VOS_PINS: "write" } { cargo test -p vos-statement --features fixtures --test fixtures every_fixture_is_judged_on_the_jam_only_host_as_recorded -- --exact }
    with-env { VOS_PINS: "write" } { cargo test -p vos-statement-service --test service a_140_kib_extrinsic_is_read_as_the_proof -- --exact }
    with-env { VOS_PINS: "write" } { cargo test -p vos-pvm-recair --test recursion masked::the_masked_wrap_verifies_on_the_jam_only_host -- --exact }
    just kit-lock
    let moved = (git status --porcelain -- blobs.lock pvm/proof/src/constants.rs pvm/proof/fixtures \
        pvm/proof/counts.txt pvm/proof/kit/Cargo.lock pvm/proof/final-verifier/wasm/blob/Cargo.lock \
        pvm/proof/fuzz/Cargo.lock | lines); \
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

# The gates' table: by gate, each build `cargo tree <args>` resolves (its
# normal and build edges, for every target). What a gate refuses in its
# builds is read from the manifests, beside what it names: a package's
# `[package.metadata.vos]` `test-features`, each of its test-only features
# with the gates that refuse it, and `test-package`, the gates that refuse
# the package itself. A feature named there that the package does not
# define, or a gate no row builds, fails here, so a renamed feature is
# never silently passed. Each package's enabled features (`{f}`) are
# compared whole, so one a feature enables through another is caught.
# `_forbidden <gate>...` resolves each build the gates name once, prints
# every feature enabled and package held, and fails on any, or when a
# build does not resolve.
_forbidden +gates:
    let table = [ \
        [gate args]; \
        [venue-model "--workspace"] \
        [venue-model "-p vos-statement-service --features pvm-guest"] \
        [seeded-masks "--workspace"] \
        [seeded-masks "--manifest-path pvm/proof/fuzz/Cargo.toml --locked"] \
        [seeded-masks "--manifest-path pvm/proof/final-verifier/wasm/run/Cargo.toml"] \
        [seeded-masks "--manifest-path pvm/proof/final-verifier/wasm/blob/Cargo.toml --locked"] \
        [debug-internals "--workspace"] \
        [debug-internals "-p vos-statement-service --features pvm-guest"] \
        [debug-internals "--manifest-path pvm/proof/final-verifier/wasm/run/Cargo.toml"] \
        [debug-internals "--manifest-path pvm/proof/final-verifier/wasm/blob/Cargo.toml --locked"] \
        [test-device-format "--workspace"] \
        [heap-peak "--workspace"] \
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
    if (open pvm/proof/Cargo.toml | get features.debug-internals | any {|feature| $feature | str contains 'seeded-masks' }) { error make { msg: "debug-internals implies seeded masks" } }

# The production builds' leaks, each build resolved once (`_forbidden`):
# the masked prover's test seams (`seeded-masks`: `vos-pvm-recair`'s
# seeded randomness and forced proof, the final verifier's `other-pins`,
# the proof crate's `chip-isolated`), on no normal or build edge of any
# workspace member nor of the workspaces built apart, and not implied by
# the proof crate's `debug-internals`; the debug outputs and the carrier
# audit's seam (`debug-internals`: the PVM's and the prover's traces and
# dumps, `vos-pvm-recair`'s `watch`); the test device format; the model venue (`venue-model`: `vos-venue`'s `model`
# and Kreivo's mock, `kreivo-mock`, on no normal or build edge of any
# workspace member; `vos-statement`'s `model-judge` in neither the node,
# the `vos` binary nor the JAM statements service's program, which the
# development tools' harnesses link), and the guests' heap peak
# (`heap-peak`: `vos-statement`'s and the JAM statements service's, a
# measurement build's, in no workspace member's, the `vos` binary's with
# the prover nor the venues' guests' builds).
check-no-leaks: (_forbidden "venue-model" "seeded-masks" "debug-internals" "test-device-format" "heap-peak") _seeded-masks-unimplied
    print "no test seam, debug output, test device format, heap peak or model venue in a production build"

# The builds without std, for an embedded target on core and alloc
# alone, built from the toolchain's source. merkle-crdt, without its
# `std` feature. vraft, the Raft core, with and without its simulator
# (the `sim` feature). The proof verifier, which reads every admitted
# format, with the proof crate's verifier path under it: both are
# `no_std` crates, so a `std` path in either fails the build. The
# verifier builds for
# the same embedded target, where no dependency has std either, and for
# wasm32, the target of an on-chain verifier; the workspace's toolchain file
# installs wasm32.
# The final verifier, on the recursion AIR's bodies, the space's anchor
# types, and the statement's venue check over both, for the embedded
# target, for wasm32 with every nightly feature refused (their source
# builds on stable), and for the PVM
# with the standard library built from source, with the venue's JAM refine
# program, which `vos-pvm-recair`'s wrap tests and the fixtures' and the
# end-to-end tests run on the JAM-only host: `final-verify.elf`, the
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
    cargo build -p vos-pvm-proof-verifier --target thumbv7em-none-eabihf -Zbuild-std=core,alloc
    cargo build -p vos-pvm-proof-verifier --target wasm32-unknown-unknown
    cargo build -p vos-pvm-final-verifier --target thumbv7em-none-eabihf -Zbuild-std=core,alloc
    with-env { RUSTFLAGS: "-Zallow-features=" } { cargo build -p vos-pvm-final-verifier --target wasm32-unknown-unknown --target-dir target/no-nightly-features }
    cargo build -p vos-anchor --target thumbv7em-none-eabihf -Zbuild-std=core,alloc
    with-env { RUSTFLAGS: "-Zallow-features=" } { cargo build -p vos-anchor --target wasm32-unknown-unknown --target-dir target/no-nightly-features }
    cargo build -p vos-statement --target thumbv7em-none-eabihf -Zbuild-std=core,alloc
    with-env { RUSTFLAGS: "-Zallow-features=" } { cargo build -p vos-statement --target wasm32-unknown-unknown --target-dir target/no-nightly-features }
    just build-final-verify
    cargo clippy -p vos-statement --release --features pvm-guest --bin final-verify {{guest_flags}} --quiet -- -D warnings
    just build-statement-service
    cargo clippy -p vos-statement-service --release --features pvm-guest --bin statement-service {{guest_flags}} --quiet -- -D warnings
    cd pvm/proof/final-verifier/wasm/blob; cargo clippy --release --locked --quiet -- -D warnings
    just check-blobs

# The verifier kit (`pvm/proof/kit/vos_kit.py`), which a chain's runtime
# vendors (Kreivo's `vendor/vos-verifier/`, `spaces-pallet.md` §3), written
# into `dir`: `vos-anchor`, `vos-statement`, `vos-pvm-final-verifier`,
# `vos-pvm-recair-air` and `vos-pvm-poseidon2` with concrete manifests (Stwo
# a git dependency at the pin, without default features; `pvm-guest` left
# in VOS), the golden fixtures, the conformance
# vectors and a `VENDOR` file naming the commit (and the tag) and the
# tree's hash. From the working tree, or from `rev`, a tag or a commit: a
# release vendors from a tag.
vendor-verifier dir rev="":
    if "{{rev}}" == "" { python3 -I pvm/proof/kit/vos_kit.py vendor {{dir}} } else { python3 -I pvm/proof/kit/vos_kit.py vendor {{dir}} --rev {{rev}} }

# A vendored kit checked against the commit its `VENDOR` names: the tree's
# hash, then the kit vendored anew from that commit by its own script, the
# fixtures and the conformance vectors with it, every file compared; here
# against this checkout, a kit vendored at a commit accepted. A consumer
# runs `pvm/proof/kit/vos-sync.sh`, copied outside its kit, which pins VOS's
# repository, refuses a kit of another tag than the one it expects and
# runs the tag's script, never the kit's own: `scripts/vos-sync.sh
# vendor/vos-verifier <tag>` (`spaces-pallet.md` §3.1).
vos-sync dir:
    python3 -I pvm/proof/kit/vos_kit.py sync {{dir}} --vos . --allow-untagged --scratch target/kit/scratch

# The kit as Kreivo builds it: vendored from the working tree into a
# workspace of its own, built alone and `--locked` (on the kit's lockfile,
# `pvm/proof/kit/Cargo.lock`) for `wasm32v1-none` on Kreivo's stable
# toolchain (1.94.1, the target installed as Kreivo's CI installs it), no
# `std` feature, model venue (`vos-statement`'s `model-judge`) or test seam
# (the final verifier's `other-pins`) enabled in any crate it links;
# `vos-statement`'s `fixtures`
# reader built for the host; and the sync check's own test
# (`pvm/proof/kit/check.py`): a one-byte change in a vendored file refused,
# the kit's own script never trusted, `VENDOR`'s tag required and checked.
check-kit: _kit-workspace
    cd target/kit/build; cargo +1.94.1 build --workspace --target wasm32v1-none --locked --quiet
    cd target/kit/build; let std = (cargo +1.94.1 tree --workspace -e normal --target wasm32v1-none -f '{p}|{f}' \
        --prefix none --locked | lines | where {|line| $line | split row '|' | last | split row ',' \
        | any {|feature| $feature in [std model-judge other-pins] } } | uniq); \
        if ($std | is-not-empty) { error make { msg: \
        $"std, the model venue or a test seam reaches the kit: ($std | str join ', ')" } } else { \
        print "no std feature, model venue or test seam in the kit's wasm32v1-none build" }
    cd target/kit/build; cargo +1.94.1 build -p vos-statement --features fixtures --locked --quiet
    python3 -I pvm/proof/kit/check.py --scratch target/kit/sync

# The kit's lockfile, after its crates' dependencies change: VOS's own
# lockfile, pruned to what the kit links.
kit-lock: _kit-workspace
    cp Cargo.lock target/kit/build/Cargo.lock
    cd target/kit/build; cargo +1.94.1 build --workspace --target wasm32v1-none --quiet
    cp target/kit/build/Cargo.lock pvm/proof/kit/Cargo.lock

# The side workspaces' lock files, after a dependency changes: the root's
# copied in, pruned by cargo to what each workspace links, kept, then held
# to the root's (`check-locks`). The Wasm blob's (whose bytes `blobs.lock`
# pins) and the prover's fuzz targets'; the blob's runner keeps its own,
# for wasmtime, a tool that is no part of the blob.
locks:
    for dir in [pvm/proof/final-verifier/wasm/blob pvm/proof/fuzz] { cp Cargo.lock $"($dir)/Cargo.lock"; cargo metadata --manifest-path $"($dir)/Cargo.toml" --format-version 1 | ignore }
    just check-locks

# Every package of the side workspaces' lock files, its name, version and
# source, the root lock's, but each workspace's own and the tools only it
# links (`tools/gates/locks.nu`): the verifier's dependencies resolve to
# one version everywhere it is built.
check-locks:
    nu tools/gates/locks.nu

_kit-workspace:
    if not ((do { rustup target list --installed --toolchain 1.94.1 } | complete).stdout | lines \
        | any {|target| $target == 'wasm32v1-none' }) { \
        rustup toolchain install 1.94.1 --profile minimal --target wasm32v1-none --no-self-update }
    rm -rf target/kit/build
    python3 -I pvm/proof/kit/vos_kit.py vendor target/kit/build/vendor/vos-verifier
    {workspace: {resolver: "3", members: (glob target/kit/build/vendor/vos-verifier/*/Cargo.toml \
        | each {|manifest| $manifest | path dirname | path relative-to ($env.PWD | path join target/kit/build) } \
        | sort)}, profile: {dev: {debug: false}}} | to toml | save -f target/kit/build/Cargo.toml
    cp pvm/proof/kit/Cargo.lock target/kit/build/Cargo.lock

# The fuzz targets, built apart with `cargo fuzz` (`pvm/proof/fuzz`):
# the final verifier on arbitrary bytes, on
# the golden wraps mutated, on format 39's layout past its header and on
# its queried parts reshaped within the layout's bounds; the statement's
# and the space's decoders and the venue's check; prove-then-verify on
# random programs; the device verifier on ingress's bytes and on the
# golden device proof mutated, under 47; the compiler's derive on ELF
# bytes; a standard program's parse and run on both backends; and the JAM
# statements service's refine on work items. A target's
# property is no panic and nothing accepted but a golden (a device proof:
# its one encoding).
# Each target's libFuzzer bounds where they are not the default's (an
# input of 256 KiB and a byte, 8 GiB, ten minutes an input): a device
# input up to an io-hash and a whole device proof (`MAX_PROOF_BYTES`), and
# an ELF as large under the memory and time derive is held to whatever the
# ELF claims.
_fuzz_limits := '{device_verify_bytes: [-max_len=1572896 -rss_limit_mb=8192 -timeout=600], derive_elf: [-max_len=1572896 -rss_limit_mb=512 -timeout=10]}'
_fuzz_default := '[-max_len=262145 -rss_limit_mb=8192 -timeout=600]'
# The fuzz builds' flags, which replace `.cargo/config.toml`'s: the host's
# `target-cpu=native`.
_fuzz_rustflags := '-C target-cpu=native'

# Each target's checked-in corpus (`replay/<target>.tar` of
# `pvm/proof/fuzz`, unpacked into its `target/replay/` by `vos-pvm-fuzz-corpus`, `pvm/proof/corpus`) run
# once, every input, optimized and without a sanitizer: no crash, within
# the memory `fuzz` gives a target (a kernel's segments proved take about
# 3 GB). `cargo
# run --example paths` there lists what each input reaches. `cargo fuzz`
# sets RUSTFLAGS, which replaces the host's `target-cpu=native`
# (`.cargo/config.toml`), so the recipes pass it again: without it the
# prover's SIMD falls back to its generic code, and one proof takes many
# minutes. `cargo fuzz` takes no `--locked`: `cargo fetch --locked` first
# refuses a lock file the build would change.
fuzz-replay:
    cd pvm/proof/fuzz; cargo fetch --locked
    cd pvm/proof/fuzz; cargo run -q --locked --manifest-path ../corpus/Cargo.toml -- unpack replay target/replay; \
        with-env { RUSTFLAGS: '{{_fuzz_rustflags}}' } { for target in (open Cargo.toml | get bin.name) { cargo fuzz run -O -s none --target-dir target/no-sanitizer $target \
        $"target/replay/($target)" -- -runs=0 -rss_limit_mb=8192 } }

# What each replay corpus reaches (`cargo run --example paths` in
# `pvm/proof/fuzz`), held to `pvm/proof/fuzz/reach.txt`: every verdict it
# lists for a target reached by one of the target's inputs at least, so a
# corpus that drifts off a check fails `gate`.
fuzz-reach:
    cd pvm/proof/fuzz; cargo run -q --locked --manifest-path ../corpus/Cargo.toml -- unpack replay target/replay; \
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
    cd pvm/proof/fuzz; cargo run --release --locked --example seed
    cd pvm/proof/fuzz; cargo run -q --locked --manifest-path ../corpus/Cargo.toml -- unpack replay target/replay; \
        with-env { RUSTFLAGS: '{{_fuzz_rustflags}}' } { for target in (open Cargo.toml | get bin.name \
        | where {|target| $target != "prove_verify_roundtrip" }) { let limits = ({{_fuzz_limits}} | get -o $target \
        | default {{_fuzz_default}}); mkdir $"corpus/($target)"; \
        cargo fuzz run -a $target $"corpus/($target)" $"target/replay/($target)" -- -max_total_time={{secs}} \
        -len_control=0 ...$limits; rm -rf $"target/merged/($target)"; mkdir $"target/merged/($target)"; \
        cargo fuzz run -a $target $"target/merged/($target)" $"corpus/($target)" $"target/replay/($target)" -- \
        -merge=1 ...$limits; cargo run -q --locked --manifest-path ../corpus/Cargo.toml -- pack $"target/merged/($target)" $"replay/($target).tar" } }
    git add -N pvm/proof/fuzz/replay

# Each target `secs` seconds from its corpus (a minute in `slow`, five in
# `slow full`), the prover's seeded from the fixtures and
# the anchor's vectors, the checked-in corpus beside it (unpacked into
# `target/replay/`): no crash. One at a
# time; the sanitized targets with debug assertions and overflow checks
# (`-a`), the prove target optimized and without a sanitizer, its proving
# too slow under either. A target with no corpus yet (none seeded, never
# run here) starts from an empty one beside its replay.
fuzz secs="60":
    cd pvm/proof/fuzz; cargo run --release --locked --example seed
    cd pvm/proof/fuzz; cargo run -q --locked --manifest-path ../corpus/Cargo.toml -- unpack replay target/replay; \
        with-env { RUSTFLAGS: '{{_fuzz_rustflags}}' } { for target in (open Cargo.toml | get bin.name) { let limits = ({{_fuzz_limits}} | get -o $target | default {{_fuzz_default}}); \
        mkdir $"corpus/($target)"; let build = if $target == "prove_verify_roundtrip" { \
        [-O -s none --target-dir target/no-sanitizer] } else { [-a] }; \
        cargo fuzz run ...$build $target $"corpus/($target)" $"target/replay/($target)" -- -max_total_time={{secs}} \
        -len_control=0 ...$limits } }

# The workspace's dependencies (`deny.toml`, cargo-deny): every licence on
# the AGPL-compatible allowlist, no advisory of the RustSec database but
# those the file names with its reason, and no source but crates.io and
# the forks it lists. A crate held in two versions fails but those the
# file names with their reasons; yanked crates are warnings.
# The advisory database is fetched; without a network it is the cached one.
# Then the side workspaces' graphs, on their lock files: no advisory and no
# other source there either (the root's ignores that match nothing there
# allowed): the Wasm blob's and the fuzz targets' (`just locks`) and the
# bench guests'. The Wasm runner's is held to its licences and sources
# alone: it pins wasmtime at the version a Polkadot client runs the blob
# under, which its measurements must match, and sc-allocator, whose
# advisories, like wasmtime's, are that client's and reach no shipped code.
# The verifier kit's (`pvm/proof/kit/Cargo.lock`) is no workspace's here:
# it is the root's pruned to what the kit links (`kit-lock`), which the
# root's check holds.
deny:
    cargo deny check --hide-inclusion-graph
    for manifest in ([pvm/proof/final-verifier/wasm/blob/Cargo.toml pvm/proof/fuzz/Cargo.toml] \
        ++ (glob pvm/bench/guests/*/Cargo.toml --exclude ['**/target/**'] | path relative-to $env.PWD)) { \
        cargo deny --locked --manifest-path $manifest check --hide-inclusion-graph -A advisory-not-detected advisories \
        sources }
    cargo deny --locked --manifest-path pvm/proof/final-verifier/wasm/run/Cargo.toml check --hide-inclusion-graph licenses sources

# The device verifier built alone, ingress's build (`vos-pvm-device`
# without its `prover` feature): it builds and lints clean, and its normal
# dependencies hold neither the prover (`vos-pvm-recair`), nor the runtime
# and its recompiler (`vos-pvm`), nor `rayon`.
check-device-verifier:
    cargo clippy -p vos-pvm-device --no-default-features --quiet -- -D warnings
    let crates = (cargo tree -p vos-pvm-device --no-default-features -e normal --prefix none \
        | lines | each {|line| $line | split row ' ' | first } | uniq); \
    let linked = ($crates | where {|name| $name in ["vos-pvm", "vos-pvm-recair", "rayon"] }); \
    if not ($linked | is-empty) { error make { msg: $"the device verifier links ($linked | str join ', ')" } }; \
    print "the device verifier links neither the prover, nor the runtime, nor rayon"

# The layers: a package under `pvm/` has no path dependency outside
# `pvm/`, on a normal, a build or a dev edge, so the PVM, its compiler,
# its prover and the actor ABI read, build and test alone. Git and registry
# dependencies (the Stwo fork) are allowed, and listed. Every package
# under `pvm/` is read, the
# workspaces built apart included (`cargo metadata` of each manifest).
check-layers:
    let manifests = (glob pvm/**/Cargo.toml --exclude ['**/target/**'] | where {|manifest| open --raw $manifest | str contains '[package]' }); \
    if ($manifests | is-empty) { error make { msg: "no package under pvm/" } }; \
    let packages = ($manifests | each {|manifest| cargo metadata --no-deps --offline --format-version 1 \
        --manifest-path $manifest | from json | get packages | where manifest_path == $manifest | first }); \
    let edges = ($packages | each {|package| $package.dependencies \
        | each {|dependency| { package: $package.name, dependency: $dependency.name, kind: ($dependency.kind \
        | default normal), path: ($dependency.path? | default "" | if ($in | is-empty) { "" } else { $in \
        | path relative-to $env.PWD }), source: ($dependency.source? | default "") } } } | flatten); \
    let local = ($edges | where path != ""); \
    let outside = ($local | where {|edge| not ($edge.path | str starts-with "pvm/") }); \
    print $"git crates allowed: ($edges | where {|edge| $edge.source | str starts-with 'git+' } | get dependency | uniq | str join ', ')"; \
    for edge in $outside { print -e $"($edge.package) -> ($edge.dependency) \(($edge.kind)\): ($edge.path) is outside pvm/" }; \
    if ($outside | is-not-empty) { error make { msg: "a package under pvm/ depends on a path outside pvm/" } }; \
    print $"no package under pvm/ depends on a path outside it: ($packages | length) packages, ($local | length) path edges"

# The inner loop: formatting, then the lints and the tests of the packages
# that differ from `base` and of every package depending on them
# (`tools/gates/changed.nu`), each test in nextest's `default` profile,
# which leaves the heavy binaries out. The proof crate's and the bench's
# suites are left to `gate` and `slow`; the venues' refine programs are
# built when a package that runs them is tested.
check base="origin/master": fmt-check
    let changed = (nu tools/gates/changed.nu {{base}} | complete); \
        if $changed.exit_code != 0 { print -e $changed.stderr; error make { msg: "check: the changed packages could not be read" } }; \
        let selected = ($changed.stdout | lines); \
        if ($selected | is-empty) { print "check: no workspace package differs from {{base}}" } else { \
        cargo clippy ...($selected | each {|p| [-p $p] } | flatten) --all-targets --quiet -- -D warnings; \
        let tested = ($selected | where {|p| $p not-in [vos-pvm-proof vos-pvm-bench] }); \
        if ($tested | any {|p| $p in [vos-statement vos-statement-service] }) { \
        just build-final-verify build-statement-service }; \
        let features = ([[package feature]; [vos-anchor vectors] [vos-statement fixtures]] | where package in $tested \
        | each {|row| $"($row.package)/($row.feature)" }); \
        let flags = if ($features | is-empty) { [] } else { [--features ($features | str join ',')] }; \
        if ($tested | is-not-empty) { cargo nextest run --no-tests=pass ...($tested | each {|p| [-p $p] } | flatten) \
        ...$flags } }

# A step's gate, on the whole tree: every check but the prover suites. The
# recipes it depends on, then every test binary of the workspace (nextest's
# `gate` profile), the recursion AIR's suites that share their proofs in
# one process, the proof crate's library tests, the guests' heap peak and
# the doc tests.
gate: fmt-check clippy doc-check deny check-locks check-layers check-device-verifier check-no-std check-no-leaks check-kit fuzz-replay fuzz-reach test-bench
    cargo nextest run --profile gate --workspace --exclude vos-pvm-proof --exclude vos-pvm-bench --features vos-anchor/vectors,vos-statement/fixtures
    cargo test -p vos-pvm-recair --test recursion --test gates -- --test-threads=4 --skip wrap_files::
    cargo nextest run --profile gate -p vos-pvm-proof --lib
    cargo nextest run --profile gate -p vos-statement --features heap-peak --test heap
    cargo test --workspace --exclude vos-pvm-proof --exclude vos-pvm-bench --exclude vos-pvm-recair --exclude vos-pvm-device --exclude vos-pvm-fuzz-corpus --features vos-anchor/vectors,vos-statement/fixtures --doc

# The milestone tier, after `gate` (it holds the proving suites alone),
# under a 12 GiB memory cap on a host for proving, e.g.
# `systemd-run --user --scope -p MemoryMax=12G -p MemorySwapMax=0 just slow`:
# the bench's proving tests, the prover suites (`test-proof`) and the fuzz
# targets. `medium`: the leakage tests at their medium N and the fuzz
# targets a minute each; `full`, before a release: the leakage tests at
# their full N (2,000 proofs a witness on the small circuit, 32 on the real
# wrap, 256 a witness on the device segment) and five minutes a target.
# Its builds may take `CARGO_BUILD_JOBS` 8 to 12: the proving tests keep
# their own thread limits.
slow mode="medium":
    if "{{mode}}" not-in [medium full] { error make { msg: "slow takes `medium` or `full`" } }
    just test-bench-proof
    if "{{mode}}" == "full" { with-env { LEAKAGE_N: "2000", LEAKAGE_WRAP_N: "32", LEAKAGE_SEGMENT_N: "256" } { just test-proof } } else { just test-proof }
    just fuzz (if "{{mode}}" == "full" { 300 } else { 60 })

# Use the repository's hooks, which run only once this sets them:
# `fmt-check` before a commit, `check` before a push of HEAD from a tree
# that is HEAD alone (`.githooks/pre-push`).
install-hooks:
    git config core.hooksPath .githooks
