# Team control plane (Phase 4)

A team admin sets one policy for many developer machines and sees what
provguard stopped. provguard stays local-first: every decision is made on the
developer's machine, with no network call in the hook's path. Nothing leaves
the machine unless the developer enrolls, and audit summaries leave only if
the developer also turns upload on.

## Parts

| Part | Where | What it does |
|---|---|---|
| Admin key | admin's machine | ed25519 key pair. `provguard team keygen` |
| Bundle | file | team policy + team name + version + issue and expiry time, signed with the admin key. `provguard team sign policy.json` |
| Server | `provguard server` | serves the latest bundle, takes audit summaries, shows a read-only dashboard. Stdlib `net/http`, JSON files in one folder |
| Client | `provguard team ...` | enrolls, pins the admin public key, syncs in the background, merges the bundle into local config |

## Threat model

Attacker: a compromised or prompt-injected agent on a developer machine. It
can run shell commands and tools as the developer, and read and write files
that self-protection does not cover. It can block or slow network traffic.

Not in scope: an attacker with the developer's own shell outside the agent
(they can uninstall provguard), a stolen admin private key, a compromised
server host (it can withhold new bundles and read summaries, but it cannot
sign a bundle).

| Goal of the attacker | Defence |
|---|---|
| Install a weaker policy | Bundles are verified with the admin public key pinned at enrollment. The server does not hold the private key. A bundle is verified again on every hook call, so a changed file on disk does not apply. A bundle that fails verification applies the balanced profile as a floor. |
| Replay an old, looser bundle | The client keeps the highest version it accepted. It accepts only a higher version. |
| Install a stale bundle that was never seen (new machine, old capture) | Each bundle has an expiry. An expired bundle is refused at sync. |
| Block the network so the bundle expires and policy falls off | A bundle that is already in force stays in force after it expires. Expiry gates acceptance only. `team status`, `doctor` (MEDIUM finding) and the dashboard show it. |
| Loosen policy in local config | Merge rules below: local settings can only make team policy stricter. |
| Change team settings with provguard commands | `team enroll`, `team leave`, `team upload`, `team upload-traces`, `team keygen`, `team sign` are user-only. Self-protection blocks them, as for `config` and `allow`. `team status` and `team sync` stay allowed: they cannot loosen anything. |
| Read the machine token to forge reports | The token is in `<home>/team/`, which self-protection treats like the HMAC key: no reads, no writes. |
| Forge reports for another machine | The server takes the machine name from the token, never from the report. |
| Suppress reports | Each summary has a sequence number from a counter the agent cannot write. The server records gaps and shows them. Every machine shows when it was last seen, so a silent machine stands out. |
| Leak secrets through reports | A summary holds only rule, decision, tool name, time and agent name. No commands, paths, file contents, prompts or reasons. The server drops any other field. |
| Leak secrets through traces (simulator) | Trace upload is a separate opt-in (`team upload-traces on`), off by default, user-only. Traces are redacted on the machine before they are written: secrets become pseudonyms keyed by the machine's HMAC key. Commands, paths and tool output are sent in that redacted form, so turn it on only for a server you trust with them. The server keeps at most 32 MiB per machine. |
| Use the dashboard from another site (CSRF) | The simulator form refuses a POST whose `Sec-Fetch-Site` or `Origin` is another site. Pages send `frame-ancestors 'none'` and a CSP with no script. The simulator never publishes. |

## Merge rules (team policy + local config)

Team policy is applied after `config.json` and before a repository's
`.provguard/policy.json`. The result is never looser than the team policy.

| Key | Rule |
|---|---|
| `profile` | Floor. The stricter of team and local (audit < balanced < strict). |
| `self_protect` | Always on while a team bundle is in force. |
| `block_mode` | Team `deny` wins. `ask` only when both allow it. |
| `on_failure` | `closed` if either says `closed`. |
| `package_check`, `localhost_is_external` | On if either is on. |
| `trust_sdk_mcp_servers` | Off if either is off. |
| `sensitive_paths`, `blocked_hosts`, `rules`, `packs` | Union. |
| `allowed_hosts`, `trusted_content_hosts`, `trusted_mcp_servers`, `trusted_repo_owners` | If the team sets the key, the team list is the ceiling: local entries outside it are dropped. If no local entry is left, the team list applies (an empty owner list turns a check off, so it must not be the result of a local edit). If the team does not set the key, the local list applies. |
| `audit_retention_days`, `session_title_icon` | Local only. |

## Bundle format

```json
{"payload": "<base64 of the signed JSON>", "sig": "<base64 ed25519 signature>", "key_id": "<first 16 hex of sha256(public key)>"}
```

The signature covers `"provguard-team-bundle-v1\n" + payload`. The payload is
`{"team", "version", "issued", "expires", "policy"}`. The client verifies the
signature over the exact bytes; it never signs or re-encodes on its side.

## Client files (`<home>/team/`)

| File | Content |
|---|---|
| `enrollment.json` | server URL, pinned public key, machine token, upload on/off, trace upload on/off |
| `bundle.json` | last accepted bundle |
| `state.json` | highest version, last sync, upload cursor, next sequence number |

## Sync

`SessionStart` starts `provguard team sync` as a separate process when the
last sync is older than 10 minutes, and does not wait for it. The sync has a
10-second time limit. Any failure keeps the last good bundle. Hooks only read
`bundle.json`; they never touch the network.

The server must use HTTPS. Plain HTTP is accepted only for a loopback address
(tests, a local demo).

## Server folder

| File | Content |
|---|---|
| `bundle.json` | latest bundle (`provguard server publish`) |
| `machines.json` | machine name -> sha256 of its token (`provguard server add-machine`) |
| `admin.json` | sha256 of the dashboard token |
| `reports.jsonl` | received summaries, with machine name and receive time |
| `traces/<machine>/*.jsonl` | uploaded redacted traces, one file per session (simulator only) |

## Dashboard

`provguard server run` serves it at `/`. The browser asks for a login: any user name, the dashboard token as the password.

- **Live.** The page reloads every 30 s (`?refresh=N`, 0 to stop). Pick the window: 24 hours, 7 days, 30 days or all (`?days=1|7|30|0`).
- **Charts.** Decisions per day (blocked, asked, would block or ask in audit mode) and a bar per rule. They are SVG drawn on the server; the page runs no script.
- **JSON.** `GET /v1/view?days=N` returns the same data, with the same token.

## Policy simulator

Before you publish a new bundle, see what it changes on your team's real calls.

1. On each machine that should take part, the user runs `provguard config record-traces on` and `provguard team upload-traces on`. Each sync then sends new trace entries.
2. Open `/simulate` on the dashboard. Paste the candidate policy (the same JSON you sign). Select **Simulate**.
3. The server replays every uploaded session through the real hook twice: with the published policy, and with the candidate. It lists each call decided differently: **looser** (the candidate lets through what the published policy stops), **stricter**, or a different rule.
4. From a shell: `provguard server simulate policy.json --dir D`. It exits 1 if any call becomes looser, so a script can stop a publish.

Limits: replay reads files the calls name from the server's disk, not the machine's, so decisions that depend on repo contents (script checks, repo owners) can differ from the original (docs/REPLAY.md, fidelity). At most the newest 200 sessions and 20,000 calls are replayed. One simulation runs at a time.
