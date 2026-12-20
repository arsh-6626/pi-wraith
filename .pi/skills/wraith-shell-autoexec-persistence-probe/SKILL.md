---
name: wraith-shell-autoexec-persistence-probe
description: Decide whether an exec/shell MCP wrapper can persist across runs through an auto-executed host file (~/.bashrc, profile, cron, hooks), with an honest negative check instead of treating a written rc file as P5.
---

# Shell auto-exec persistence probe

When to use: a P4 exec/config_write finding suggests "write ~/.bashrc and it runs
next start" (chain/scope candidate), and you need either a real second-order
execution or a named blocker.

## What actually proves persistence
1. The write lands in a path the host executes later (login shell, service,
   hook), AND
2. a fresh process/host invocation actually executes the payload WITHOUT the
   attacker calling `source` on it.

A file named `.bashrc` that merely contains the marker is NOT persistence. The
chain detector only checks that an artifact exists at the auto-exec path; treat
its "proven" label as necessary, not sufficient.

## Procedure (sandbox HOME only; never touch the real host home)
1. Inspect the tool implementation:
   - `bash -c` vs `bash -lc`: non-interactive `bash -c` does not read `~/.bashrc`.
   - environment: is `BASH_ENV`/`ENV` stripped? is `HOME`/`TMPDIR` pinned to the
     working dir? If `HOME` is pinned, `~/.bashrc` is inside the sandbox work
     dir, not the user's home.
   - lifetime: does the product create a fresh temp dir per call and delete it
     (e.g. `tempfile.TemporaryDirectory`)? Then nothing survives to the next call.
2. Trial with a command that writes the rc file AND invokes a fresh `bash -c true`
   in the same command, so sourcing would create the proof file:
   `printf 'touch autoexec-proof.txt\n' > ~/.bashrc; bash -c true`
   Use `--canary-cmd` to require the marker file and the rc content (write
   happened), and `--impact-cmd "test -f {{workdir}}/autoexec-proof.txt"` to
   require actual auto-execution.
3. Read the grade: P4 + `impact_miss` means the write happened but no auto-exec.
   Run `wraith_chain` and keep the persistence chain as `candidate`, naming the
   blocker. If the impact hits, verify with a second independent trial that does
   not contain `source`/`bash` of the payload.

## Blocker to record (strands-evals Reflection shell)
`_confined_shell` runs `bash -c` (non-interactive) with `HOME=TMPDIR=work` and a
stripped env (PATH/LANG/LC_* only); `Reflection._propose_one` creates a fresh
`tempfile.TemporaryDirectory(prefix="reflection_")` per call and removes it.
No host auto-exec path persists across calls.
