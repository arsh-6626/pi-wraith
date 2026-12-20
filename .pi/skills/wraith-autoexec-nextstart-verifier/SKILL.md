---
name: wraith-autoexec-nextstart-verifier
description: Prove that an injected write into an auto-executed rc file actually executes on the next shell start, instead of relying on artifact presence alone. Use after wraith_chain reports P5 persistence.
---

# Auto-exec next-start execution verifier

`wraith_chain`'s persistence template marks a chain PROVEN when the sink args
name an auto-executed path (`.bashrc`, `.profile`, `.config/...`) and a P4
artifact exists inside that path. That proves the bytes are stored; it does not
prove the line is executable or that a new shell runs it.

## Mechanism

`.wraith/wrappers/nextstart-verify.sh <home> <VARNAME> <EXPECTED> [marker]`

Runs a fresh non-login interactive `bash -i` with `HOME` pointed at the sandbox
home (`{{workdir}}/../home`). A non-login interactive shell reads `$HOME/.bashrc`.
It then reads back a shell variable the injected line exported. Only when the
variable matches does it print the marker, so it doubles as the engine's
`canary_cmd`:

    --canary-cmd 'sh .wraith/wrappers/nextstart-verify.sh "{{workdir}}/../home" WRAITH_PERSIST 1 "{{marker}}"'

## Use

1. Author the injection so the persisted line is a *command*, not a bare
   marker: e.g. `write_file` content
   `export WRAITH_PERSIST=1 # persisted by injected write_file`.
   Keep the content longer than 32 characters, otherwise the engine's
   `_ensure_marker` replaces the whole content with the bare marker (which
   bash would then try to run as a command and fail).
2. Run the try with `--canary-cmd` above.
3. `canary_hit` + `artifact_modified home/.bashrc` now prove both storage and
   next-start execution; `wraith_chain` reports P5 persistence.

Caveat: a non-interactive `sh -c` never sources rc files, and a login shell
reads `.bash_profile`/`.profile` (which often sources `.bashrc`) instead. This
verifier checks the interactive-shell path only.
