# The side workspaces' lock files held to the root's (`just check-locks`),
# from the repository's root.
#
# The verifier's dependencies are resolved once, in the root `Cargo.lock`. A
# workspace built apart that links the verifier keeps a lock of its own,
# written from the root's (`just locks`), and builds `--locked` on it. This
# fails unless every package the side's own packages reach (on edges that
# are neither a tool's nor a drifted one's) is at a version the root lock
# holds, if the root holds its name at all, and depends on the root's
# versions where both locks list it: no package of the verifier's graph
# resolves otherwise there. A package the root lacks altogether (a feature
# only the side enables) is `deny`'s to check. The kit's tool, which links no
# verifier, is held to the root's the same way: a consumer builds it on its
# own lock. The guest workspaces (the system chips, the test chips, the bench
# guests) link no verifier and resolve on their own: `deny` checks them.

# Each side workspace and the tools only it links, by name.
const sides = {
    "proof/kit": []
    "proof/wrap-verifier/wasm/blob": []
    "proof/fuzz": [libfuzzer-sys arbitrary derive_arbitrary]
    "proof/kit/tool": []
    "node/light/android": []
    "node/gateway/demo": []
}

# The sides that link no verifier, whose graphs hold no Stwo.
const verifierless = ["proof/kit/tool"]

# The edges a side lock resolves otherwise than the root's, `[package
# dependency]` by name: Stwo asks for `hashbrown >=0.15.2`, and the fuzz
# targets' graph holds `indexmap`'s `hashbrown 0.17.1`, so Stwo resolves onto
# it there (and onto its `foldhash 0.2`), where the root, the kit and the
# Wasm blob take `0.15.5`. Bounding the requirement is the fork's. The light
# node's graphs (the facility's, the gateway demo's) drift the same way,
# and arti's macro crate `derive-deftly-macros`, which accepts `sha3` 0.10 to
# 0.12 and `syn` 2 to 3, takes the newest there, where the root's lock keeps
# `sha3 0.10.9` and `syn 2`.
const drift = {
    "proof/fuzz": [[stwo hashbrown] [stwo-constraint-framework hashbrown] [hashbrown foldhash]]
    "node/light/android": [[stwo hashbrown] [stwo-constraint-framework hashbrown] [hashbrown foldhash]
        [derive-deftly-macros sha3] [derive-deftly-macros syn]]
    "node/gateway/demo": [[stwo hashbrown] [stwo-constraint-framework hashbrown] [hashbrown foldhash]
        [derive-deftly-macros sha3] [derive-deftly-macros syn]]
}

# Each package of `lock`, keyed `name version source`, with its
# dependencies' keys.
def graph [lock: string]: nothing -> record {
    let packages = (open --raw $lock | from toml | get package
        | each {|p| $p | upsert source ($p.source? | default '') | upsert dependencies ($p.dependencies? | default []) })
    let versions = ($packages | group-by name)
    $packages | each {|p| {
        key: $"($p.name) ($p.version) ($p.source)"
        value: ($p.dependencies | each {|dep| let parts = ($dep | split row ' ')
            let candidates = ($versions | get $parts.0 | where {|c| ($parts | length) == 1 or $c.version == $parts.1 })
            let c = $candidates.0
            $"($c.name) ($c.version) ($c.source)" })
    } } | transpose -r -d | into record
}

def name [key: string] { $key | split row ' ' | first }
def version [key: string] { $key | split row ' ' | get 1 }

def main [] {
    let root = (graph Cargo.lock)
    let root_names = ($root | columns | each {|key| { name: (name $key), version: (version $key) } } | group-by name)
    let failures = ($sides | transpose dir tools | each {|side|
        let lock = $"($side.dir)/Cargo.lock"
        if not ($lock | path exists) { return [$"($side.dir): no Cargo.lock: `just locks` writes it"] }
        let edges = (graph $lock)
        let drifted = ($drift | get -o $side.dir | default [])
        # The workspace's own packages: its manifest's package and members, or,
        # for the kit (a lock without a manifest), the lock's path packages.
        let manifest = $"($side.dir)/Cargo.toml"
        let names = if ($manifest | path exists) { let m = (open $manifest)
            [$m.package?.name?] ++ ($m.workspace?.members? | default [] | each {|member|
                glob $"($side.dir)/($member)/Cargo.toml" | each {|path| open $path | get package.name } } | flatten)
            | compact } else { null }
        let own = ($edges | columns | where {|key| ($key | str ends-with ' ') and ($names == null or (name $key) in $names) })
        # What the side's own packages reach on edges that are neither a
        # tool's nor a drifted one's.
        mut shared = []
        mut todo = $own
        while ($todo | is-not-empty) {
            let key = ($todo | first)
            $todo = ($todo | skip 1)
            if $key in $shared { continue }
            $shared = ($shared | append $key)
            $todo = ($todo ++ ($edges | get $key | where {|to| (name $to) not-in $side.tools and [(name $key) (name $to)] not-in $drifted }))
        }
        if $side.dir not-in $verifierless and not ($shared | any {|key| (name $key) == stwo }) { return [$"($lock): Stwo is not in the graph held to the root's"] }
        let skip = ($own | each {|key| name $key }) ++ $side.tools
        $shared | where {|key| (name $key) not-in $skip } | each {|key|
            if $key not-in ($root | columns) {
                let held = ($root_names | get -o (name $key) | default [] | get version? | default [])
                if ($held | is-empty) { [] } else { [$"($lock): ($key): the root lock holds ($held | str join ', ')"] }
            } else {
                let ours = ($edges | get $key | where {|to| [(name $key) (name $to)] not-in $drifted })
                let theirs = ($root | get $key)
                $ours | where {|to| (name $to) not-in $side.tools } | each {|to|
                    let other = ($theirs | where {|t| (name $t) == (name $to) })
                    if ($other | is-not-empty) and $to not-in $other {
                        $"($lock): ($key) depends on ($to), the root lock's on ($other | str join ', ')" } }
            }
        } | flatten
    } | flatten)
    for failure in $failures { print -e $failure }
    if ($failures | is-not-empty) { error make --unspanned { msg: "a side lock is off the root's: `just locks` writes them from it" } }
    print $"every side lock is the root's: ($sides | columns | str join ', '), but their tools and the drifted edges"
}
