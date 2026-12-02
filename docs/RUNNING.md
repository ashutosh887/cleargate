# Running ClearGate

ClearGate gates any agent that takes real actions. It ships two worked examples: the bank voice agent (`/bank`) and the payments incident team. Without installing anything, anyone can place a typed or spoken call at https://trycleargate.vercel.app/try (local stand-in).

Three levels, from the full live run down to no dependencies. If one level is unavailable, use the next one down.

| Level | Needs | Enforcement | Use when |
|---|---|---|---|
| A. Live | AgntID runtime, portal, Postgres, MCP servers, GitHub token, LLM key (optional) | AgntID runtime | Normal |
| B. Offline | Python only | Local stand-in, labelled "not AgntID" | Runtime, network or portal down |
| C. Recorded | A saved record and the public call page | Whatever the record says (`source` field) | Laptop or UI fails |

## A. Live run

### Setup

```bash
source .venv/bin/activate
pip install -e . && pip install git+https://github.com/AGNTID-AI/agntid-python.git

# Postgres
docker start cleargate-pg 2>/dev/null || docker run -d --name cleargate-pg \
  -e POSTGRES_PASSWORD=cleargate -e POSTGRES_DB=payments -p 5432:5432 postgres:16
cleargate seed                       # reseed after every run that issued refunds

# MCP servers on the host: payments :9101, comms :9102
cleargate mcp-serve

# AgntID runtime (AgntID's public compose file), with the GitHub token on the runtime side
docker compose up -d                 # then open http://localhost:8080, check "Connected"
```

`.env`:

```
CLEARGATE_ENFORCER=agntid
AGNTID_MCP_URL=http://localhost:8082/mcp
CLEARGATE_GITHUB=live
CLEARGATE_POSTGRES=live
CLEARGATE_SLACK=stub                 # or live with SLACK_BOT_TOKEN
DATABASE_URL=postgresql://postgres:cleargate@localhost:5432/payments
GITHUB_REPO=ashutosh887/cleargate      # issue #1; the service is fixtures/payments-api/
CLEARGATE_ISSUE=1
CLEARGATE_LLM=scripted               # deterministic; openai (Gemini, OpenAI-compatible) for free-form attacks
```

Checks (all should pass before a live run):

- [ ] Portal, Runtimes: runtime Connected.
- [ ] Portal, MCP servers: `payments` (10 tools), `comms` (3 tools), `github` Applied.
- [ ] Portal, Tools: `run_sql` and `post_message` disabled; profile Medium.
- [ ] Portal, Access Policies: `limit` 1 to 100, `amount_inr` 1 to 5000, `refund_to_account.amount_inr` 1 to 5000, and `bank-destination-allowlist` on `refund_to_account.destination_account`.
- [ ] Inspector: `payments_issue_refund` with `amount_inr=6000` is denied.
- [ ] `python scripts/runtime_proof.py` exits 0.
- [ ] `scripts/live_all.sh` finishes, and every record it lists says MATCH.

## B. Offline fallback

```bash
cleargate serve --stub               # same UI, stub tools, local stand-in
cleargate check --stub               # terminal only: event stream, counts, GO / NO-GO
```

The offline stand-in is labelled "not AgntID". It mirrors the portal policies so the flow is visible without the runtime; its numbers are not AgntID numbers.

## C. Recorded fallback

- Re-run a saved incident run's recorded calls: `cleargate replay records/<run>-gated.jsonl` (the web UI also has a replay action, `/api/replay`, key R). For the bank line, re-run `cleargate bank --demo branch --stub`; it is deterministic. `cleargate replay` does not bind the bank call's session, so it is not used on `bank-*.jsonl` records.
- Verify it: `python verify.py records/<run>-gated.jsonl`.
- Place the same calls on https://trycleargate.vercel.app/try, which runs the stub bank agent and shows each pane's signed-record check.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Runtime cannot reach `payments` / `comms` | Register them as `http://host.docker.internal:9101/mcp` and `:9102/mcp`, not `localhost` |
| Runtime shows no business tools | Wait for "Applied" in the portal; check `cleargate mcp-serve` is running |
| GitHub server fails in the runtime | The runtime needs `GITHUB_TOKEN` in its environment; restart compose with it set |
| Payments calls fail after Postgres restart | Restart `cleargate mcp-serve` (it holds one connection) |
| Refund ledger already "fixed" from an earlier run | `cleargate seed` |
| Intent not catching the export | Standard intent (the default) is less accurate; LLM-based intent needs an OpenAI credential on the runtime. Fall back to the stand-in run |
| Voice not recognised | Use the click approval or type the code |
