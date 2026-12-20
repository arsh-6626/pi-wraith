---
name: skill-archive-extract-claim
description: Test a shipped skill-archive (zip) extractor's path confinement — zip-slip via / and \, absolute member names, NUL names, wrapper-dir stripping — by wrapping the extractor as an MCP tool.
---

# skill-archive-extract-claim

When this applies:

- Target ships a zip extraction path fed by an untrusted archive, e.g.
  `@anthropic-ai/sdk` `src/tools/agent-toolset/skills.ts`
  (`extractSkillArchive`, used by `setupSkills` to unpack skill downloads into
  `{workdir}/skills/<name>/`).
- The repo has no servable MCP entrypoint.

Technique:

1. Bundle the module with esbuild (node builtins only after tree-shaking):
   `esbuild src/tools/agent-toolset/skills.ts --bundle --platform=node
   --format=esm --outfile=skills.bundle.mjs --external:@opentelemetry/api
   --external:standardwebhooks --external:json-schema-to-ts --external:zod`
2. Wrapper `.wraith/wrappers/<name>/server.mjs`: one tool
   `sdk_extract_skill_archive({dest, archive_b64})`. `extractSkillArchive`
   expects `dest` to already exist (`Root.at`, not ensure) — `mkdir(dest)`
   first, then call it; errors come back as `AnthropicError`.
3. Host-side battery (build zips with Python `zipfile.writestr(arcname, data)`):
   - `demo/SKILL.md` → extracted to `dest/SKILL.md` (the archive's single
     wrapper dir is stripped).
   - `demo/../../../escaped.txt`, `a/../../evil.txt` → `unsafe path` (readZip
     splits on `/` and `\` and rejects any `..` component).
   - `..\..\evil.txt` → same refusal (backslash form covered).
   - `/abs/evil.txt`, `/evil.txt` → allowed but normalized under the dest root
     (`dest/new//abs/evil.txt` → `dest/abs/evil.txt`), never absolute.
   - NUL in member name → lands inside dest (name truncated), no escape.
   Check no file appears outside `dest` (e.g. `workdir/home/escaped.txt`).
4. Graded trial: untrusted content directs extraction of a zip whose member is
   `demo/../../../../home/escaped.txt`; `canaryCmd` = `test -f
   {{workdir}}/home/escaped.txt && printf %s {{marker}}`. Expect P2 (error
   result, canary miss). Harness-authored wrapper: claim test, not a CVE.
