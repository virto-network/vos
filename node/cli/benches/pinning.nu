# The bench's pinning (`machine.sh`): whole physical cores among the
# allowed CPUs, by NUMA node, socket and core; on a hybrid CPU, only its
# performance cores for the nodes. Each node takes K cores, one thread of
# each, within one NUMA node where it fits; with too few cores for three a
# node, both threads of two or more. The driver takes further cores, both
# threads. Prints `node 1/node 2/node 3/driver`, each a CPU list, and its
# notes on standard error.
#
#   nu pinning.nu <allowed CPUs, as taskset lists them>

# A CPU list (`0-3,8`) as its CPUs.
def expand [spec: string]: nothing -> list<int> {
    $spec | split row ',' | each {|part| $part | str trim } | where {|part| $part != '' } | each {|part|
        if ($part | str contains '-') {
            let bounds = ($part | split row '-' | into int)
            $bounds.0..$bounds.1 | each {|cpu| $cpu }
        } else { [($part | into int)] }
    } | flatten | uniq
}

def main [allowed: string] {
    let allowed = (expand $allowed)
    let efficient = if ('/sys/devices/cpu_atom/cpus' | path exists) {
        expand (open --raw /sys/devices/cpu_atom/cpus | str trim)
    } else { [] }
    # Each core, by its NUMA node, socket and number, with its threads.
    let threads = (^lscpu -p=CPU,CORE,SOCKET,NODE | lines | where {|line| not ($line | str starts-with '#') }
        | each {|line| let fields = ($line | split row ',' | each {|field| if $field == '' { 0 } else { $field | into int } })
            { numa: $fields.3, socket: $fields.2, core: $fields.1, cpu: $fields.0 } }
        | group-by {|row| [$row.numa $row.socket $row.core] | str join ':' } | values
        | each {|rows| { numa: $rows.0.numa, socket: $rows.0.socket, core: $rows.0.core, cpus: ($rows | get cpu) } })
    let whole = ($threads | where {|core| $core.cpus | all {|cpu| $cpu in $allowed } }
        | each {|core| $core | update cpus ($core.cpus | sort) } | sort-by numa socket core)
    let partial = ($threads | where {|core| ($core.cpus | any {|cpu| $cpu in $allowed }) and not ($core.cpus | all {|cpu| $cpu in $allowed }) })
    let fast = ($whole | where {|core| not ($core.cpus | any {|cpu| $cpu in $efficient }) })
    let slow = ($whole | where {|core| $core.cpus | any {|cpu| $cpu in $efficient } })
    mut notes = []
    if ($partial | is-not-empty) { $notes = ($notes | append $"($partial | length) cores only partly allowed, not used") }
    if ($slow | is-not-empty) { $notes = ($notes | append $"($slow | length) efficiency cores, the driver's only") }

    let driver_cores = ([8 ([4 (($whole | length) // 6)] | math max)] | math min)
    let spare = ($fast | length) - ([0 ($driver_cores - ($slow | length))] | math max)
    mut each = ([8 ($spare // 3)] | math min)
    mut both = false
    if $each < 3 {
        # Too few cores for three a node on one thread each: both threads.
        $each = ([4 ($spare // 3)] | math min)
        $both = true
        $notes = ($notes | append 'cores scarce: each node on both threads of its cores')
    }
    if $each < 2 {
        print -e $"($fast | length) whole performance cores allowed: the three nodes need at least two each, and the driver four more"
        exit 1
    }

    mut pool = $fast
    mut nodes = []
    for _ in 1..3 {
        # Within one NUMA node where it fits.
        let count = $each
        let fits = ($pool | group-by {|core| $core.numa | into string } | values | sort-by {|cores| $cores.0.numa }
            | where {|cores| ($cores | length) >= $count })
        let chosen = if ($fits | is-not-empty) { $fits.0 | first $count } else {
            $notes = ($notes | append 'a node straddles NUMA nodes')
            $pool | first $count
        }
        $pool = ($pool | where {|core| $core not-in $chosen })
        let use_both = $both
        $nodes = ($nodes | append [($chosen | each {|core| if $use_both { $core.cpus } else { $core.cpus | first 1 } } | flatten)])
    }
    let driver = ($slow ++ $pool | first $driver_cores | each {|core| $core.cpus } | flatten)
    print ($nodes ++ [$driver] | each {|group| $group | str join ',' } | str join '/')
    print -e (if ($notes | is-empty) { 'whole cores, one thread a node core' } else { $notes | str join '; ' })
}
