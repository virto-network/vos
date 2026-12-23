# Services on a local PolkaJam testnet, which this starts and stops:
# - `agent` (the default): the agent kernel deployed with the counter and
#   the shop, a workflow suspended in one work package and resumed in later
#   ones, every state read witnessed against the root on chain, each batch
#   checked against a VOS node in process (`vos-jam-dev testnet`);
# - `statements`: the JAM statements service deployed and driven through
#   its items, each a package submitted by RPC with its extrinsics, its
#   outcome read back (`vos-jam-dev statements`);
# - `both`: the agent, then the statements service beside it;
# - `chain`: the end to end on chain, `vos-node`'s `chain` test, its
#   testnet's clock the host's shifted by the eight bytes (milliseconds,
#   little-endian) of a file the test writes (`clock-shift.c`, preloaded
#   into the testnet's nodes): so the chain's time passes `MaxRootAge`
#   within the run.
#
# It needs systemd's user manager and what the mode runs, built: `just
# build-programs build-test-chips` for the agent and the chain, `just
# build-statement-service` for the statements and the chain, which also
# needs the host's C compiler (`cc`). POLKAJAM names
# the directory of PolkaJam's binaries, v0.8.0 by default (sha256
# e90c8ccd… of its release archive); the run's files go
# to a new directory under TMPDIR (or /tmp), or JAM_RUN, and the testnet's
# chain under TMPDIR too. The testnet runs PolkaJam's interpreter: its
# recompiler needs vm.unprivileged_userfaultfd=1. It logs in UTC, as the
# record's times are.

const ROOT = path self ../..
const RPC = "localhost:19800"

# A workspace's target directory.
def target [workspace: string]: nothing -> string {
    $env.CARGO_TARGET_DIR? | default ($ROOT | path join $workspace target)
}

# What the testnet's `syncState` answers, or nothing.
def sync-state []: nothing -> string {
    try {
        http post --max-time 10sec --content-type application/json $"http://($RPC)" {
            jsonrpc: "2.0", id: 1, method: "syncState", params: []
        } | to json
    } catch { "" }
}

def main [
    mode: string = "agent" # agent, statements, both or chain
] {
    if $mode not-in [agent statements both chain] {
        error make --unspanned { msg: $"no mode ($mode): agent, statements, both or chain" }
    }
    let polkajam = ($env.POLKAJAM? | default ($env.HOME | path join .cache/vos/polkajam/v0.8.0/polkajam-v0.8.0-linux-x86_64))
    let programs = (target agent/system-chips | path join riscv64em-vos/release)
    let chips = (target agent/test-chips | path join riscv64em-vos/release)
    let agent = ($programs | path join vos-agent.elf)
    let service = (target "" | path join riscv64em-vos/release/statement-service.elf)
    let needed = {
        agent: [$agent ($chips | path join lean.elf)]
        statements: [$service]
        chain: ([$agent ($programs | path join vos-representative.elf) $service]
            ++ ([balance window reader] | each {|chip| $chips | path join $"($chip).elf" }))
    }
    let modes = if $mode == both { [agent statements] } else { [$mode] }
    let binaries = ([polkajam-testnet polkajam jamt] | each {|binary| $polkajam | path join $binary })
    let missing = ($binaries ++ ($modes | each {|mode| $needed | get $mode } | flatten) | where {|file| not ($file | path exists) })
    if ($missing | is-not-empty) {
        error make --unspanned { msg: $"missing: ($missing | str join ' ')", help: "just build-programs build-test-chips build-statement-service" }
    }
    let answered = (try { http get --allow-errors --full --max-time 2sec $"http://($RPC)"; true } catch { false })
    if $answered { error make --unspanned {
        msg: $"something already answers on ($RPC): stop it first"
        help: "a killed run's testnet: systemctl --user stop 'vos-jam-testnet-*'"
    } }

    let scratch = ($env.TMPDIR? | default --empty "/tmp" | path expand)
    let run = ($env.JAM_RUN? | default --empty { mktemp --directory --tmpdir-path $scratch vos-jam-testnet.XXXXXX } | path expand)
    mkdir ($run | path join builder)
    # The testnet's clock: the host's, shifted by the file's milliseconds.
    let clock = if $mode == chain {
        let shift = { LD_PRELOAD: ($run | path join clock-shift.so), VOS_CLOCK_SHIFT: ($run | path join clock-shift) }
        ^cc -O2 -shared -fPIC -o $shift.LD_PRELOAD ($ROOT | path join tools/jam-dev/clock-shift.c) -ldl
        0x[0000000000000000] | save --raw --force $shift.VOS_CLOCK_SHIFT
        $shift
    } else {
        ^cargo build --quiet -p vos-jam-dev --manifest-path ($ROOT | path join Cargo.toml)
        {}
    }

    let unit = $"vos-jam-testnet-($nu.pid)"
    let log = ($run | path join testnet.log)
    let status = try {
        let logging = if ($env.RUST_LOG? | is-empty) { {} } else { { RUST_LOG: $env.RUST_LOG } }
        start $unit $polkajam $log ({ TZ: UTC, TMPDIR: $scratch, POLKAVM_BACKEND: interpreter } | merge $logging | merge $clock)
        let build = ([
            $"PolkaJam: ($polkajam)"
            (^($polkajam | path join polkajam) --version)
            (^($polkajam | path join jamt) --version)
            "backend: interpreter"
        ] | str join "\n")
        $"($build)\n" | save --force ($run | path join build.txt)
        print $build
        if $mode == chain {
            chain $run $log $polkajam $service
        } else {
            let dev = (target "" | path join debug/vos-jam-dev)
            let common = [--polkajam $polkajam --rpc $RPC]
            if agent in $modes {
                ^$dev testnet ...$common --agent $agent --chips $chips --data ($run | path join builder) | ^tee ($run | path join vos.log)
            }
            if statements in $modes {
                (^$dev statements ...$common --service $service --fixtures ($ROOT | path join proof/fixtures)
                    --data ($run | path join statements) | ^tee ($run | path join statements.log))
            }
            0
        }
    } catch {|error|
        print --stderr $"failed: ($error.msg)"
        $error.exit_code? | default 1
    } finally { stop $unit $log $scratch }

    # What the testnet said of the packages it did not take.
    for record in ([builder/record.txt statements/record.txt record.txt] | each {|file| $run | path join $file } | where {|file| $file | path exists }) {
        let errors = (open --raw $log | lines | where {|line| $line =~ ' ERROR ' })
        let said = (["the testnet's errors:"] ++ (if ($errors | is-empty) { ["  none"] } else { $errors }) | str join "\n")
        $"($said)\n" | save --append $record
        print $said
    }
    print $"run: ($run)"
    exit $status
}

# The testnet as a unit of the user's systemd, which holds its memory and
# every process of it, its output in `log` alone. Killed by a signal other
# than Ctrl-C's, this script leaves it running, and its time's limit ends it.
def start [unit: string, polkajam: path, log: path, settings: record] {
    "" | save --raw --force $log
    (^systemd-run --user --quiet --collect $"--unit=($unit)" -p MemoryMax=12G -p MemorySwapMax=0 -p RuntimeMaxSec=3h
        -p $"StandardOutput=append:($log)" -p $"StandardError=append:($log)"
        ...($settings | items {|name, value| $"--setenv=($name)=($value)" })
        ($polkajam | path join polkajam-testnet))
    for _ in 1..120 {
        if (sync-state | str contains '"Completed"') {
            print $"testnet up: unit ($unit), log ($log)"
            return
        }
        sleep 1sec
    }
    error make --unspanned { msg: "the testnet never came up" }
}

def stop [unit: string, log: path, scratch: path] {
    ^systemctl --user stop $unit | complete | ignore
    print "testnet stopped"
    # The chain's own files, which the testnet keeps in a directory of its own.
    let chain = (try { open --raw $log | lines | parse "testnet: Working directory: {dir}" | get 0.dir } catch { "" })
    if ($chain | str starts-with ($scratch | path join testnet-)) { rm --recursive --force $chain }
}

# `vos-node`'s end to end on chain: its exit code. It captures its own
# standard error: a failure's message is there.
def chain [run: path, log: path, polkajam: path, service: path]: nothing -> int {
    with-env {
        VOS_E2E_RUN: $run, VOS_E2E_RPC: $RPC, POLKAJAM: $polkajam, VOS_E2E_SERVICE: $service
        VOS_CLOCK_SHIFT: ($run | path join clock-shift), VOS_E2E_TESTNET_LOG: $log
    } {
        try {
            (^cargo test -p vos-node --features chain --test chain --manifest-path ($ROOT | path join Cargo.toml)
                run:: -- --nocapture --test-threads=1 o+e>| ^tee ($run | path join chain.log))
            0
        } catch {|error|
            try { ^grep -A8 panicked ($run | path join stderr) }
            $error.exit_code? | default 1
        }
    }
}
