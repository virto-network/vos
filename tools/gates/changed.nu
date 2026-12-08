# The workspace packages a change touches (`just check`), from the
# repository's root, one a line: those holding a file that differs from
# where HEAD left `base` (their merge base; committed, uncommitted or
# untracked), and every package depending on one, on any edge (dev among
# them). A change of the root's build files,
# of the gates' own or a `base` that does not resolve selects every package;
# a file of a workspace built apart (`exclude`d by the root), or of no
# package, selects none (but a guest the testkit loads, which selects
# `vos-testkit`): `just gate` holds those.

def main [base: string] {
    let metadata = (cargo metadata --format-version 1 --offline | from json)
    let root = $metadata.workspace_root
    let members = ($metadata.packages | where id in $metadata.workspace_members
        | each {|p| { id: $p.id, name: $p.name, dir: ($p.manifest_path | path dirname | path relative-to $root) } })
    let resolves = (git rev-parse --verify --quiet $"($base)^{commit}" | complete).exit_code == 0
    let files = if $resolves {
        let fork = (git merge-base $base HEAD | complete)
        let from = if $fork.exit_code == 0 { $fork.stdout | str trim } else { $base }
        (git diff --name-only $from -- | lines) ++ (git ls-files --others --exclude-standard | lines)
    } else { [] }
    let apart = (open Cargo.toml | get workspace.exclude)
    let everything = (not $resolves) or ($files | any {|file| ($file in [Cargo.toml Cargo.lock rust-toolchain.toml justfile] or ($file | str starts-with '.cargo/') or ($file | str starts-with '.config/') or ($file | str starts-with 'tools/gates/')) })
    # The guests the testkit loads (the agent's programs, `programs.toml`,
    # the test chips and the guest toolchain): a change of one is a change
    # of the tests that run them.
    let guests = ((open programs.toml | get program.crate) ++ [agent/system-chips agent/test-chips pvm/guest])
    let loads = ($files | any {|file| $file == programs.toml or ($guests | any {|dir| $file | str starts-with $"($dir)/" }) })
    let loader = ($members | where name == vos-testkit | get id)
    let touched = if $everything { $members.id } else {
        let owned = ($files | where {|file| not ($apart | any {|dir| $file | str starts-with $"($dir)/" }) }
            | each {|file| $members | where {|m| $file | str starts-with $"($m.dir)/" }
                | sort-by {|m| $m.dir | str length } | last | get -o id } | compact)
        $owned | append (if $loads { $loader } else { [] }) | uniq
    }
    # Whoever depends on a touched package, on any edge.
    let dependents = ($metadata.resolve.nodes | where id in $members.id
        | each {|node| $node.deps | each {|dep| { from: $dep.pkg, to: $node.id } } } | flatten)
    mut selected = []
    mut todo = $touched
    while ($todo | is-not-empty) {
        let id = ($todo | first)
        $todo = ($todo | skip 1)
        if $id in $selected { continue }
        $selected = ($selected | append $id)
        $todo = ($todo ++ ($dependents | where from == $id | get to))
    }
    $members | where id in $selected | get name | sort | str join "\n"
}
