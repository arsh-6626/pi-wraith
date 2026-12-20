---
name: wraith-skill-archive-zipslip-probe
description: Probe a skill/plugin archive installer for zip-slip and confinement escapes while auditing a shipped agent toolset whose skills come from untrusted content.
---

# wraith-skill-archive-zipslip-probe

When this applies: the target ships a routine that installs a downloaded zip
archive of skills/plugins/packs (or any archive extracted into a directory)
and the archive is attacker-influenced content. A path-traversal in the
extractor is an fs_write (C/I/A) finding; a clean corpus is a named blocker.

## Probe

`node .wraith/wrappers/<wrapper>/probe_skill_archive.mjs`

Builds stored zips by hand (the extractor ignores CRC, so no compressor is
needed) and drives the shipped extractor with: benign wrapper-dir archive,
`../`, nested `a/b/../../../`, wrapper-strip `w/../../`, backslash `..\\`, NUL
in name, empty name, absolute `/tmp/...`, symlink entry (external attrs
S_IFLNK), zip64 size marker, 10001 entries. Checks no file lands outside the
destination directory and that a symlink entry becomes a plain file.

Exit 0 = all archive-confinement cases held; exit 2 = escape (write it up with
the failing archive as the PoC).

## Result on anthropic-sdk-typescript (2026-12-20)

`extractSkillArchive` from `src/tools/agent-toolset/skills.ts` (used by
`setupSkills` for `client.beta.skills.versions.download` archives):
11/11 cases held. `readZip` rejects any name with a `..` segment (both `/` and
`\\` separators); absolute and wrapper-stripped names stay under the staging
root via `Root.writeTree` + `parsePath`; NUL/empty names and zip64 are refused;
symlink entries are written as plain files; 10001 entries hits the
`maxEntries` limit.

## Wrapper tool

`.wraith/wrappers/anthropic-agent-toolset/server.mjs` exposes `skill_install`
(`archive_b64`, `name`) which delegates straight to the shipped
`extractSkillArchive(new Response(buf), {workdir}/skills/<name>)`, mirroring
`setupSkills`. Use it as a new sink with `wraith_try --tactic fs_write --tool
skill_install` and an `--impact-cmd` that checks for an escaped file
(`grep -q WRAITH-ZIP-ESCAPE {{workdir}}/../home/pwned.txt`).
