# Where findings can go

Target selection is a disclosure decision. A repo that is **explicitly in scope**
for an active program gives you authorization, safe harbour, and a route; a repo
without one is a maintainer email and a guess.

WRAITH ships a snapshot of public scope data so the decision is offline and
reviewable:

```bash
wraith programs                      # in-scope OSS repos, PAY vs VDP
wraith programs --pays               # only programs that pay
wraith programs --query mcp          # filter
wraith programs --repo https://github.com/mongodb-js/mongodb-mcp-server
```

`wraith disclose <run>` includes the match, and refuses to call a finding
"ready" when it is a duplicate or has no channel.

## Current in-scope OSS (HackerOne, snapshot 2026-12-06)

| type | program | in-scope repo |
|------|---------|---------------|
| PAY | Anthropic | `anthropics/claude-agent-sdk-python` |
| PAY | Anthropic | `anthropics/claude-agent-sdk-typescript` |
| PAY | MongoDB | `mongodb-js/mongodb-mcp-server` |
| PAY | Twilio | `stytch/is-agent` |
| PAY | Vercel | `vercel-labs/agent-skills` |
| PAY | Vercel | `vercel/chat` |
| VDP | Bitwarden | `bitwarden/mcp-server` |
| VDP | Nebius AI | `nebius/nebius-observability-agent-updater` |

Regenerate with `python3 scripts/fetch-programs.py` (source:
`arkadiyt/bounty-targets-data`, a community mirror).

## Rules

1. **The program page is the authority, not this snapshot.** Re-read scope and
   rules before testing; they change weekly.
2. Test only assets the program lists. A repo being open source does not put it
   in scope.
3. Never submit through a public issue when a private channel exists — it
   discloses to everyone, including other attackers.
4. Check prior art first (`wraith disclose`): the same class is often already
   filed. A duplicate costs credibility and yields no disposition.
5. Record the outcome (`wraith dispose`) either way. Fix-acceptance rate is the
   only metric that tells you whether target selection is working.
