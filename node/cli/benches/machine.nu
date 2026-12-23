# The process bench's rows on a machine of its own, each node on physical
# cores of its own (one thread a core where there are cores enough, the
# siblings left idle), the driver on further cores: what a laptop's
# shared, hyperthreaded pinning cannot show. Run from anywhere in the
# checkout:
#
#   nu node/cli/benches/machine.nu --plan
#
# Builds the agent's programs, the test chips and the benches, then runs:
# the in-process bench (one node: under load, one request alone, a query, a
# workflow's resume); one agent and the quiet, query (applied and
# linearizable) and idle rows, then a failover of the idle agents; one agent
# with its sessions spread over the nodes; the 64 agents, closed and open,
# and their knee, then a failover under them. Everything goes into
# `bench-<host>-<time>/` in the directory it is run from, with the machine's
# description and a summary, which names the runs that failed, and into a
# `.tar.gz` of it to send back. It takes about ten minutes, five more with
# `--data`, a quarter of an hour more with `--soak`, and longer the first
# time, which builds everything.
#
# On a machine with another service, list the cores left to the bench, and
# pin that service to the others (for a systemd service, `CPUAffinity=`):
# leaving its CPUs out does not keep it off the bench's. Keep `--data` off
# another service's database disk: the rows sync it constantly.
#
# Ctrl-C stops it, the stores of a run cut short removed. Killed, or its SSH
# session closed, it may leave its nodes running and leaves their stores,
# those on tmpfs in memory: `systemctl --user stop 'vos-bench-*.scope'`, then
# remove `/dev/shm/vos-bench`, and `vos-bench` in `--data`.
#
# Needs: Linux 6.7 or later (the JIT's write tracking), `rustup` (the
# toolchains are pinned in the checkout), `nu` on the PATH, `just`, `taskset`,
# `lscpu`, and systemd for the memory cap.

const ROOT = path self ../../..
const SHM = "/dev/shm/vos-bench"
# The rows' lines, among what a run prints, that the summary holds.
const RESULTS = '^(agent, |64 agents|quiet node|query|idle node|failover|soak|every agent|under load|a workflow|  of which|  (the )?stages|  stalls|one request|pinned:)'
const FACTS = '^\s*(Model name|CPU\(s\)|Thread|Core|Socket|NUMA node\(s\)|== cpu_)'

def refuse [why: string] {
    print --stderr $why
    exit 1
}

def main [
    --plan # describe the machine and the pinning it would use, and stop: run this first
    --cpus: string # the CPUs the runs may use, as ranges and lists (`16-31,48-63`; default: every online CPU); only cores whose threads are all listed are used
    --data: path # a directory on the disk to measure: the rows run in its `vos-bench` as well as on tmpfs
    --memory: string = "24G" # the cap on everything it runs, builds included, through `systemd-run --user`; `none` runs without one
    --soak # also the 64 agents' 15-minute soak, on tmpfs
] {
    let name = $"bench-(^uname -n | str trim)-(date now | format date '%Y%m%d-%H%M%S')"
    let out = ($env.PWD | path join $name)
    for tool in [cargo rustup nu just taskset lscpu] {
        if (which $tool | is-empty) { refuse $"($tool) is missing" }
    }
    let kernel = (^uname -r | parse --regex '^(?<major>\d+)\.(?<minor>\d+)' | into int major minor | first)
    if $kernel.major < 6 or ($kernel.major == 6 and $kernel.minor < 7) {
        refuse $"Linux (^uname -r): the node needs 6.7 or later"
    }
    let allowed = ($cpus | default { ^lscpu -p=CPU | lines | where {|line| $line !~ '^#' } | str join "," })
    if $memory != none { cap-holds $memory }
    mkdir $out
    let disk = if $data == null { null } else { $data | path expand | path join vos-bench }
    if $disk != null { mkdir $disk }

    cd $ROOT
    describe-machine $allowed $memory $disk | save --raw ($out | path join machine.txt)
    # Whole physical cores among the allowed CPUs, the nodes' on performance
    # cores, one thread of each where there are cores enough.
    let pinned = (^$nu.current-exe node/cli/benches/pinning.nu $allowed | complete)
    if $pinned.exit_code != 0 { refuse $pinned.stderr }
    let pinning = ($pinned.stdout | str trim)
    let notes = ($pinned.stderr | str trim)
    $"== pinning \(node 1 / node 2 / node 3 / driver\)\n($pinning)\n($notes)\n" | save --raw --append ($out | path join machine.txt)
    note $out $"pinning: ($pinning) \(($notes)\)"
    let facts = (open --raw ($out | path join machine.txt) | lines | where {|line| $line =~ $FACTS })
    if $plan {
        print ($facts | str join "\n") $"node 1 / node 2 / node 3 / driver: ($pinning)" $"\(($notes); described in ($out)/machine.txt\)"
        return
    }

    # The driver keeps a connection open for each session, 1,024 of them over
    # the 64 agents: as many files as a common soft limit allows in all.
    ulimit --soft --file-descriptor-count hard
    let bench = { out: $out, memory: $memory, allowed: $allowed, pinning: $pinning, unit: $"vos-bench-($nu.pid)" }
    mkdir $SHM
    let failed = try {
        build $bench
        run-rows $bench $disk $soak
    } finally { clean $bench $disk }
    let failed = if $failed == [] { [] } else { [$"failed: ($failed | str join ', ')"] }

    let logs = (glob ($out | path join "*.log") | sort | where {|log| ($log | path basename) != build.log })
    ["== machine"] ++ $facts ++ [$"pinning: ($pinning) \(($notes)\)"] ++ $failed ++ ($logs | each {|log|
        [$"== ($log | path parse | get stem)"] ++ (open --raw $log | lines | where {|line| $line =~ $RESULTS })
    } | flatten) | str join "\n" | save --raw ($out | path join summary.txt)
    ^tar czf $"($out).tar.gz" -C ($out | path dirname) $name
    note $out $"done: ($out)/summary.txt, and ($out).tar.gz to send back"
    if $failed != [] { refuse $failed.0 }
}

def note [out: path, what: string] {
    let line = $"[(date now | format date '%H:%M:%S')] ($what)"
    print $line
    $"($line)\n" | save --raw --append ($out | path join progress.txt)
}

# Refuses a cap that would not hold: a scope's MemoryMax holds only where
# the user's manager has the memory controller (a scope that starts proves
# nothing), and one above three quarters of the memory available would
# squeeze other services first.
def cap-holds [memory: string] {
    let without = "give --memory none to run without it"
    if (^systemd-run --user --scope --quiet true | complete).exit_code != 0 {
        refuse $"systemd-run --user does not work here, so the memory cap cannot be set: ($without)"
    }
    let user = (^id -u | str trim)
    let controllers = $"/sys/fs/cgroup/user.slice/user-($user).slice/user@($user).service/cgroup.controllers"
    let held = (try { open --raw $controllers | str trim | split row " " } catch { [] })
    if memory not-in $held {
        refuse $"the user's systemd manager has no memory controller \(($controllers)\), so the cap would not hold: ($without)"
    }
    let cap = ($memory | str replace --regex '([KMGT])$' '${1}iB' | into filesize)
    let available = (sys mem | get available)
    if $cap > $available * 0.75 {
        refuse $"a cap of ($memory) is above three quarters of the ($available) available: give a smaller --memory"
    }
}

def describe-machine [allowed: string, memory: string, disk: any]: nothing -> string {
    let cores = ([cpu_core cpu_atom] | where {|kind| $"/sys/devices/($kind)/cpus" | path exists }
        | each {|kind| $"== ($kind): (open --raw $'/sys/devices/($kind)/cpus' | str trim)" })
    let sections = [
        [title body];
        [uname { ^uname -a }]
        [lscpu { ^lscpu }]
        ["lscpu -e" { ^lscpu -e }]
        [caches { ^lscpu -C }]
        [governor { open --raw /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor }]
        ["numactl -H" { ^numactl -H }]
        [memory { ^free -g }]
        [disks { ^lsblk -o NAME,MODEL,SIZE,ROTA,TYPE,MOUNTPOINTS }]
        ["/dev/shm" { ^findmnt -T /dev/shm }]
        ["the disk measured" { if $disk == null { "none" } else { $"(^findmnt -T $disk)\n(^df -h $disk)" } }]
        ["transparent huge pages" { open --raw /sys/kernel/mm/transparent_hugepage/enabled }]
        ["ephemeral ports" { open --raw /proc/sys/net/ipv4/ip_local_port_range }]
        ["allowed CPUs" { $allowed }]
        ["memory cap" { $memory }]
    ]
    let head = $"== vos (^git rev-parse --short HEAD) \((^git status --porcelain | lines | length) uncommitted\)"
    let body = ($sections | each {|section|
        let said = (try { do $section.body | into string | str trim --right } catch { "unknown" })
        $"== ($section.title)\n($said)"
    })
    $"([$head] ++ $cores ++ $body | str join "\n")\n"
}

# `command` on `cpus` under the cap, in a scope of its own, named so that the
# cleanup can stop what a killed run leaves behind (its nodes, if the
# bench itself was killed).
def confined [bench: record, cpus: string, command: list<string>]: nothing -> list<string> {
    let pinned = ([taskset -c $cpus] ++ $command)
    if $bench.memory == none { return $pinned }
    [systemd-run --user --scope --quiet $"--unit=($bench.unit)-(random chars --length 8)"
        -p $"MemoryMax=($bench.memory)" -p MemorySwapMax=0] ++ $pinned
}

def build [bench: record] {
    note $bench.out "building (the first build installs the pinned toolchains and takes a while)"
    let log = ($bench.out | path join build.log)
    for command in [
        [just build-programs]
        [just build-test-chips]
        [cargo bench -p vos-cli --bench processes --no-run]
        [cargo bench -p vos-node --bench acceptance --no-run]
    ] {
        try { run-external ...(confined $bench $bench.allowed ([nice -n "10"] ++ $command)) o+e>> $log } catch {
            note $bench.out $"the build failed: see ($log)"
            error make --unspanned { msg: "the build failed" }
        }
    }
}

# One run, its output in a log of its name: whether it passed. A run that
# fails leaves the others theirs, and one the user interrupts (its signal
# the exit code, negated) ends the bench.
def measure [bench: record, name: string, cpus: string, command: list<string>, settings: record]: nothing -> bool {
    note $bench.out $"running ($name)"
    let log = ($bench.out | path join $"($name).log")
    with-env $settings {
        try {
            run-external ...(confined $bench $cpus $command) o+e> $log
            true
        } catch {|error|
            if $error.exit_code? == -2 { error make --unspanned { msg: $"interrupted during ($name)" } }
            note $bench.out $"($name) failed: see ($log)"
            false
        }
    }
}

# Every run, in turn: the names of those that failed.
def run-rows [bench: record, disk: any, soak: bool]: nothing -> list<string> {
    # The in-process bench, on node 1's CPUs.
    let alone = (measure $bench in-process ($bench.pinning | split row "/" | first) [cargo bench -q -p vos-node --bench acceptance] {})
    let rows = ([
        { name: tmpfs-agent, DATA: $SHM, ROWS: "agent,quiet,query,linearizable,idle,failover-idle" }
        { name: tmpfs-agent-spread, DATA: $SHM, ROWS: agent, SPREAD: "1" }
        { name: tmpfs-agents, DATA: $SHM, ROWS: "agents,failover" }
    ] ++ (if $disk == null { [] } else { [
        { name: disk-agent, DATA: $disk, ROWS: "agent,quiet" }
        { name: disk-agents, DATA: $disk, ROWS: agents }
    ] }) ++ (if $soak { [
        { name: tmpfs-soak, DATA: $SHM, ROWS: soak, SOAK_SECONDS: "900", SOAK_WARMUP: "100" }
    ] } else { [] }))
    let failed = ($rows | where {|row|
        let settings = ($row | reject name | insert CPUS $bench.pinning)
        not (measure $bench $row.name $bench.allowed [cargo bench -q -p vos-cli --bench processes] $settings)
    } | get name)
    if $alone { $failed } else { [in-process] ++ $failed }
}

# A run cut short leaves its stores behind, those on tmpfs in memory, and
# nodes a killed bench left running hold them open: those are stopped first.
def clean [bench: record, disk: any] {
    if $bench.memory == none {
        ^pkill -f -- $"($ROOT)/target/release/vos node run" | complete | ignore
    } else {
        ^systemctl --user stop $"($bench.unit)-*.scope" | complete | ignore
    }
    for base in ([$SHM $disk] | compact) {
        glob ($base | path join "processes-*") | each {|store| rm --recursive --force $store } | ignore
    }
}
