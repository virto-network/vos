# The docs' checks (`just doc-check`), from the repository's root. Fails when
# - a path `pvm/proof/AUDIT.md` names (in backticks, braces expanded) is no
#   file or directory under `pvm/proof/` or the root, nor the end of one
#   under `pvm/proof/` (the map gives some relative to their parent's);
# - a Rust source on a production check path (`audited`) is named by the
#   map neither by its path, nor by a directory of its crate, nor by a name
#   no other file under `pvm/proof/` has, and is no test's, vector's or
#   harness's (`unaudited`);
# - a fuzz target of `pvm/proof/fuzz` goes unnamed in `pvm/proof/SECURITY.md`;
# - a relative link of a tracked Markdown doc names no path;
# - a doc gives `pvm/proof/fixtures/wrap.proof` another length than the
#   file's, or no doc says "`wrap.proof` is N bytes";
# - an `olanod/stwo` revision a tracked file names is not the root
#   manifest's pin, or `pvm/proof/SECURITY.md` records no audit at it.

# The Rust sources on a production check path, under `pvm/proof/`: the
# verifier kit's five crates, the JAM statements service, the device
# verifier, the segment's native verifier and the column derives.
const audited = [anchor/src statement/src final-verifier/src recair-air/src poseidon2/src statement/service/src
    device/src verifier/src derive/src]
# Of those, the tests', the vectors' and the harnesses' files.
const unaudited = [anchor/src/suite.rs anchor/src/tests.rs anchor/src/vectors.rs statement/src/fixtures.rs]

# `a/{b,c}.rs` as `a/b.rs` and `a/c.rs`.
def expand [token: string]: nothing -> list<string> {
    let found = ($token | parse -r '^(?P<head>[^{]*)\{(?P<parts>[^{}]*)\}(?P<tail>.*)$')
    if ($found | is-empty) { return [$token] }
    let at = $found.0
    $at.parts | split row ',' | each {|part| expand $"($at.head)($part)($at.tail)" } | flatten
}

def audit [] {
    let proof = ($env.PWD | path join pvm/proof)
    let under = (glob $"($proof)/**/*" --exclude ['**/target/**'] | path relative-to $proof)
    let tokens = (open --raw pvm/proof/AUDIT.md
        | parse -r '`(?P<t>[A-Za-z0-9_.{},/-]+\.(?:rs|md|toml|py|sh)|[A-Za-z0-9_.{},/-]+/)`'
        | get t | each {|token| expand $token } | flatten | uniq)
    let missing = ($tokens | where {|path| ($path | str contains '/') and not (
        ($proof | path join $path | path exists) or ($path | path exists)
        or ($under | any {|known| ($known | str ends-with $"/($path | str trim -r -c '/')") }))
    } | each {|path| $"pvm/proof/AUDIT.md names ($path), which does not exist" })
    # A crate's directory: the nearest holding a manifest.
    let crate = {|file| mut dir = ($proof | path join $file | path dirname)
        while not ($dir | path join Cargo.toml | path exists) { $dir = ($dir | path dirname) }
        $dir }
    let files = ($audited | each {|dir| glob $"($proof)/($dir)/**/*.rs" --exclude ['**/target/**'] } | flatten
        | path relative-to $proof | uniq)
    if ($files | is-empty) { return ['no Rust source on the production check paths: `audited` names none'] }
    let named = ($files | where {|file| $file in $unaudited or ($tokens | any {|path|
        if ($path | str ends-with '/') {
            [$proof $env.PWD] | any {|base| let dir = ($base | path join $path | path expand)
                ($dir | path exists) and ($proof | path join $file | str starts-with $"($dir)/") and ($dir | str starts-with (do $crate $file)) }
        } else if ($path | str contains '/') {
            $file == $path or $"pvm/proof/($file)" == $path or ($file | str ends-with $"/($path)")
        } else {
            ($file | path basename) == $path and ($under | where {|known| ($known | path basename) == $path } | length) == 1
        } }) })
    $missing ++ ($files | where {|file| $file not-in $named }
        | each {|file| $"pvm/proof/AUDIT.md does not name pvm/proof/($file), on a production check path" })
}

def fuzz_targets [] {
    let security = (open --raw pvm/proof/SECURITY.md)
    open pvm/proof/fuzz/Cargo.toml | get bin.name | where {|target| not ($security | str contains $"`($target)`") }
        | each {|target| $"pvm/proof/SECURITY.md names no fuzz target ($target)" }
}

def links [docs: list<string>] {
    # The tracked files and their directories: a link resolves in a clone.
    let tracked = (git ls-files | lines)
    let known = ($tracked ++ ($tracked | each {|file| let parts = ($file | path split | drop 1)
        $parts | enumerate | each {|at| $parts | first ($at.index + 1) | path join } } | flatten) | uniq)
    $docs | each {|doc| open --raw $doc | str replace -a -r '(?s)```.*?```' ''
        | lines | each {|line| $line | str replace -a -r '`[^`]*`' ''
            | parse -r '\[[^\]]*\]\((?P<target>[^()\s]+)(?:\s+"[^"]*")?\)' | get target } | flatten
        | where {|target| not ($target =~ '^([a-z][a-z0-9+.-]*:|#)') }
        | each {|target| let path = ($target | split row '#' | first)
            let resolved = if ($path | str starts-with '/') { $path | str substring 1.. } else {
                $doc | path dirname | path join $path }
            let normal = (try { $resolved | path expand --no-symlink | path relative-to $env.PWD } catch { $resolved })
            if $normal in $known { null } else { $"($doc): links ($target), which is no tracked path" } }
    } | flatten
}

def wrap_length [docs: list<string>] {
    let length = (ls pvm/proof/fixtures/wrap.proof | get size.0 | into int)
    let said = ($docs | each {|doc| open --raw $doc
        | parse -r '`wrap\.proof`\s+is\s+(?P<n>\d{1,3}(?:,\d{3})*)\s+bytes' | get n
        | each {|n| { doc: $doc, n: ($n | str replace -a ',' '' | into int) } } } | flatten)
    let given = ($docs | each {|doc| open --raw $doc | lines | enumerate | where {|row| $row.item | str contains 'wrap.proof' }
        | each {|row| $row.item | parse -r '\b(?P<n>\d{1,3}(?:,\d{3})+|\d{4,}) ?(?:bytes|B)\b' | get n
            | each {|n| { doc: $"($doc):($row.index + 1)", n: ($n | str replace -a ',' '' | into int) } } } | flatten } | flatten)
    let none = if ($said | is-empty) { [$"no doc says \"`wrap.proof` is ($length) bytes\": the check holds nothing"] } else { [] }
    $none ++ ($said ++ $given | where n != $length | each {|row| $"($row.doc): gives wrap.proof ($row.n) bytes, the file has ($length)" })
}

def stwo_pin [] {
    let pin = (open Cargo.toml | get workspace.dependencies.stwo.rev)
    let moved = (git grep -n 'olanod/stwo' | lines | each {|line|
        $line | parse -r '(?:rev ?= ?"?|\?rev=|/blob/|olanod/stwo at `|pin `)(?P<rev>[0-9a-f]{7,40})' | get rev
        | where {|rev| not ($pin | str starts-with $rev) } | each {|rev| $"($line | split row ':' | first 2 | str join ':'): names olanod/stwo at ($rev), the pin is ($pin)" }
    } | flatten)
    let audited = (open --raw pvm/proof/SECURITY.md | parse -r "audited at the fork's revision `(?P<rev>[0-9a-f]{8,40})`" | get rev)
    $moved ++ (if ($audited | is-empty) or ($audited | any {|rev| not ($pin | str starts-with $rev) }) {
        [$"pvm/proof/SECURITY.md records no audit of Stwo's verify path at the pin ($pin | str substring 0..7)"] } else { [] })
}

def main [] {
    let docs = (git ls-files '*.md' | lines)
    let failures = (audit) ++ (fuzz_targets) ++ (links $docs) ++ (wrap_length $docs) ++ (stwo_pin)
    for failure in $failures { print -e $failure }
    if ($failures | is-not-empty) { error make --unspanned { msg: $"($failures | length) docs failures" } }
    print "AUDIT.md's paths exist and name every production source, SECURITY.md names every fuzz target, every relative link resolves, the docs give wrap.proof its length, every copy of the Stwo pin is the root's"
}
