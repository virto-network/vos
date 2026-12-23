# The repository's tooling is Rust or nu (`just check-scripts`): no tracked
# file is a script of another language, by its name or by the interpreter its
# first line names, nor is a recipe of the justfile.

const NAMES = ['*.sh' '*.bash' '*.zsh' '*.ksh' '*.fish' '*.py' '*.pl' '*.rb']

# What a tracked file's line matches of `pattern`: its file, its number and
# its text. git's own answer is 1 where nothing does.
def lines-of [pattern: string]: nothing -> list<any> {
    let found = (^git grep --no-color --line-number --null -I -E $pattern | complete)
    if $found.exit_code > 1 { error make --unspanned { msg: $"git grep failed: ($found.stderr)" } }
    $found.stdout | lines | each {|line|
        let parts = ($line | split row (char nul))
        { file: $parts.0, line: $parts.1, text: ($parts | skip 2 | str join) }
    }
}

def main [] {
    cd (^git rev-parse --show-toplevel)
    let listed = (^git ls-files -- ...$NAMES | complete)
    if $listed.exit_code != 0 { error make --unspanned { msg: $"git ls-files failed: ($listed.stderr)" } }
    let run = (lines-of '^[[:space:]]*#![[:space:]]*/'
        | where {|at| ($at.line == "1" or $at.file == justfile) and $at.text !~ '[/\s]nu(\s|$)' })
    # A recipe run by another interpreter: an attribute's, or a shell called
    # with its script.
    let recipes = (lines-of '^[[:space:]]*\[script\(|^[^#]*\b(ba|z|da|k)?sh -[a-z]*c\b' | where file == justfile)
    let found = ($listed.stdout | lines) ++ ($run ++ $recipes | each {|at| $"($at.file):($at.line)" })
    for script in $found { print --stderr $"neither Rust nor nu: ($script)" }
    if ($found | is-not-empty) { error make --unspanned { msg: "the repository's tooling is Rust or nu" } }
}
