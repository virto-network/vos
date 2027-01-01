# A test home on this machine, for an app in development (`just test-home`):
# a node that is a space of its own, its gateway's onion service, and a home
# founded there by `vos-keeper` (`docs/founding-a-home.md`), easy to claim
# at, its delays minutes. It prints the home's code, which the
# app is given, and runs until Ctrl-C.
#
# A device reaches it only through the onion, which is published on the
# public Tor network while this runs, or on a private one the `--arti` file
# names and the device's client is set to. Everything is in one directory, the
# keys included: give it again and the same home starts again, delete it and
# the home is gone. The agents are on one disk and the work asked is little:
# keep nothing there that matters.

const ROOT = path self ../..

def main [
    directory?: path # the home's: a new one under TMPDIR (or /tmp) by default
    --pool: int = 4 # the agents ready to be claimed, one a person
    --port: int = 47800 # the first of three loopback ports it listens on
    --arti: path # an arti client configuration, for a private Tor network, not the public one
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
    let arti = (if $arti == null { null } else { $arti | path expand })
    let other = (($home | path exists) and (ls --all $home | is-not-empty) and not ($home | path join node.log | path exists))
    if $other {
        error make --unspanned { msg: $"($home) holds other things: name a new directory, or a test home's" }
    }
    print --stderr (if $arti == null {
        "this publishes an onion service on the public Tor network until it stops; `--arti FILE` uses a private one"
    } else {
        $"its onion service is published on the Tor network ($arti) names"
    })
    mkdir $home
    ^chmod 700 $home
    cd $home
    try {
        serve $home $bin $programs $pool $port $arti
    } finally {
        stop (job list | get id)
    }
}

# The home in `home`, started and founded: until one of its processes stops.
def serve [home: path, bin: record, programs: path, pool: int, port: int, arti?: path] {
    let node = [node run --data node --agent ($programs | path join vos-agent.elf)]
    # The space, founded before its first agent: the node's first run makes
    # the key the space lists.
    if not ("space.genesis" | path exists) {
        let first = (job spawn { ^$bin.vos ...$node out+err> node.log })
        let key = (said $first node.log "node {key}")
        # Its store is the next command's once its process is gone.
        stop [$first]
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
            | merge (if $arti == null { {} } else { { arti: $arti } }))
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
    # Finished too, if an earlier run was stopped before its end.
    let code = (^$bin.keeper --config home.toml found --change)
    ^$bin.keeper --config home.toml top-up --to $pool --elf ($programs | path join vos-personal.elf)
        | print --stderr $"the pool: ($in | str trim)"
    $"($code)\n" | save --force home.code
    print --stderr $"the home is in ($home), its code in home.code; Ctrl-C stops it"
    print $code
    while ([$running $gateway] | all {|job| $job in (job list | get id) }) { sleep 1sec }
    error make --unspanned { msg: $"it stopped: see node.log and gateway.log in ($home)" }
}

# The jobs `jobs` killed, and their processes gone.
def stop [jobs: list<int>] {
    let pids = (job list | where id in $jobs | get pids | flatten)
    for job in $jobs { try { job kill $job } }
    while (ps | where pid in $pids | is-not-empty) { sleep 50ms }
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
