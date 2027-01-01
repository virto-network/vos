# A test home on this machine, for an app in development (`just test-home`):
# a node that is a space of its own, its gateway's onion service, and a home
# founded there by `vos-keeper` (`docs/founding-a-home.md`), easy to claim
# at, its delays minutes. It prints the home's code, which the
# app is given, and runs until Ctrl-C.
#
# A device reaches it only through the onion: this machine and the device
# both need to reach Tor, or a private Tor network the `--arti` file names
# and the device's client is set to. Everything is in one directory, the
# keys included: give it again and the same home starts again, delete it and
# the home is gone. The agents are on one disk and the work asked is little:
# keep nothing there that matters.

const ROOT = path self ../..

def main [
    directory?: path # the home's: a new one under TMPDIR (or /tmp) by default
    --pool: int = 4 # the agents ready to be claimed, one a person
    --port: int = 47800 # the first of three loopback ports it listens on
    --arti: path # an arti client configuration, for a private Tor network
] {
    let target = ($env.CARGO_TARGET_DIR? | default ($ROOT | path join target) | path join release)
    let programs = ($env.CARGO_TARGET_DIR? | default ($ROOT | path join agent/system-chips/target) | path join riscv64em-vos/release)
    let bin = { vos: ($target | path join vos), keeper: ($target | path join vos-keeper), gateway: ($target | path join vos-gateway) }
    let missing = (($bin | values) ++ [($programs | path join vos-agent.elf)] | where {|file| not ($file | path exists) })
    if ($missing | is-not-empty) {
        error make --unspanned { msg: $"missing: ($missing | str join ' ')", help: "just test-home builds them" }
    }
    let home = ($directory | default {
        mktemp --directory --tmpdir-path ($env.TMPDIR? | default --empty "/tmp") vos-test-home.XXXXXX
    } | path expand)
    mkdir $home
    ^chmod 700 $home
    cd $home

    let node = [node run --data node --agent ($programs | path join vos-agent.elf)]
    # The space, founded before its first agent: the node's first run makes
    # the key the space lists.
    if not ("space.genesis" | path exists) {
        let first = (job spawn { ^$bin.vos ...$node out+err> node.log })
        let key = (said $first node.log "node {key}")
        job kill $first
        $"1 ($key) 127.0.0.1:($port) http://127.0.0.1:($port + 1)\n" | save --force space
        ^$bin.vos space up --space space --data node | save --force space.id
    }
    let running = (job spawn { ^$bin.vos ...$node --space space out+err> node.log })
    said $running node.log "api on {socket}" | ignore

    {
        key: gateway.key
        http: $"127.0.0.1:($port + 1)"
        ssh: $"127.0.0.1:($port + 2)"
        ssh_host_key: ssh_host_key
        space: space
        nodes: [{ key: (open --raw space | split row " " | get 1), address: $"unix:($home)/node/api.sock" }]
        onion: ({ state: arti/state, cache: arti/cache, key: onion.key }
            | merge (if $arti == null { {} } else { { arti: ($arti | path expand) } }))
    } | to toml | save --force gateway.toml
    print --stderr "starting the onion service: its first start takes a minute or so"
    let gateway = (job spawn { ^$bin.gateway --config gateway.toml out+err> gateway.log })
    let ssh_host_key = (said $gateway gateway.log "ssh host key {key}")
    let onion = (open --raw gateway.log | parse --regex '(?m)^onion key (?<key>\S+)$' | get 0.key)

    if not ("agent" | path exists) {
        let agent = (^$bin.vos agent create --data node)
        $agent | save agent
    }
    {
        key: node/operator.key
        agent: (open --raw agent | str trim | into int)
        programs: $programs
        node: [{ address: "unix:node/api.sock" }]
        onion: [{ key: $onion, ssh_host_key: $ssh_host_key }]
        open: { difficulty: 8, cap: 100, period: "1h" }
        pool: { size: $pool }
        # The lease stays the default: nothing renews one.
        policy: {
            operation_delay: "2m", kit_delay: "5m", probation: "1m", seasoning: "5m", confirm_window: "1h"
        }
    } | to toml | save --force home.toml
    let code = (^$bin.keeper --config home.toml found)
    $"($code)\n" | save --force home.code
    print --stderr $"the home is in ($home), its code in home.code; Ctrl-C stops it"
    print $code
    try {
        while ([$running $gateway] | all {|job| $job in (job list | get id) }) { sleep 1sec }
    } finally {
        for job in [$running $gateway] { try { job kill $job } }
    }
    error make --unspanned { msg: $"it stopped: see node.log and gateway.log in ($home)" }
}

# What the line of `log` shaped as `pattern` names, once the job `job` wrote
# it.
def said [job: int, log: path, pattern: string]: nothing -> any {
    for _ in 1..1200 {
        let found = (try { open --raw $log | lines | parse $pattern } catch { [] })
        if ($found | is-not-empty) { return ($found | first | values | first) }
        if $job not-in (job list | get id) { break }
        sleep 250ms
    }
    error make --unspanned { msg: $"($log) never said `($pattern)`:\n(try { open --raw $log } catch { '' })" }
}
