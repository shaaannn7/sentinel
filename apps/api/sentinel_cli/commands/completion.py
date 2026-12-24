"""Shell completion generator for bash, zsh, and fish."""

from __future__ import annotations

import sys

_COMMANDS = (
    "analyze list status dashboard view themes config interactive serve "
    "inbox brain explain watch doctor completion gmail"
)

_BASH = f"""_sentinel_completions() {{
    local cur prev
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    if [[ ${{COMP_CWORD}} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "{_COMMANDS}" -- "${{cur}}") )
        return 0
    fi
    if [[ "${{prev}}" == "analyze" ]]; then
        COMPREPLY=( $(compgen -f -- "${{cur}}") )
        return 0
    fi
}}
complete -F _sentinel_completions sentinel
"""

_ZSH = f"""#compdef sentinel
_sentinel() {{
    local -a commands
    commands=({ " ".join(f'"{c}"' for c in _COMMANDS.split()) })
    _arguments '1:command:($commands)' '*:file:_files'
}}
_sentinel "$@"
"""

_FISH = "\n".join(
    f"complete -c sentinel -f -n '__fish_use_subcommand' -a '{c}'"
    for c in _COMMANDS.split()
) + "\n"


def run_completion(shell: str) -> int:
    s = shell.strip().lower()
    if s == "bash":
        sys.stdout.write(_BASH)
        return 0
    if s == "zsh":
        sys.stdout.write(_ZSH)
        return 0
    if s == "fish":
        sys.stdout.write(_FISH)
        return 0
    print(f"! Unsupported shell '{shell}'. Choose bash, zsh, or fish.", file=sys.stderr)
    return 1
