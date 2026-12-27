---
description: Build the CVE-grade report packet for a WRAITH run
argument-hint: "<run-id> [boundary argument]"
---
Produce the disclosure packet for run ${1}.

Boundary argument (required for a serious claim): ${@:2}

If no boundary argument was supplied, derive one from
`.wraith/runs/${1}/surface.json` (the ingress→sink path) and the target's own
threat model, then state it in this conversation for the user to confirm before
you call `wraith_report`.

Then call `wraith_report` with the run id, boundary, repo URL, and affected
version. Afterwards:

- verify `advisory.md` contains a `file:line` root cause, the chain, the
  boundary argument, CVSS 3.1, remediation, and the accurate concrete CWE(s);
  do not label every finding ASI02;
- verify `cve.json` is a CVE 5.0 `CVE_RECORD`;
- run the PoC bundle (`poc/<plan>/run.sh`) and confirm it reproduces;
- list the three files and the PoC path for the user.
