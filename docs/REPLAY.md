# Replay and policy what-if

Before you change a policy (mode, allowed hosts, rules, packs), replay shows
which past calls the change decides differently.

## What the audit log keeps

The audit log (`~/.provguard/audit/*.jsonl`) keeps the redacted tool input
(each string cut at 2048 characters), the decision and the rule. It keeps
tool output only as a size and a SHA-256. Output decides the session labels
(untrusted content, secrets read), so the audit log cannot be replayed.

## Recording (opt-in)

```
provguard config record-traces on     # off by default
```

When it is on, each hook call appends one line to
`~/.provguard/traces/<session>.jsonl`:

```json
{"ts":"…","agent":"claude-code","event":"PreToolUse","payload":{…},"decision":"deny","rule":"…","would":"…","profile":"balanced"}
```

- `payload` is the hook payload as the agent sent it, with every string
  redacted (`internal/redact`, all patterns, also high-entropy strings).
- A secret is not replaced by a fixed tag. It is replaced by a pseudonym:
  each letter and digit is changed to a letter or digit of the same class,
  from a stream seeded by the HMAC of the secret (the fingerprint key). The
  pseudonym keeps the token prefix (`ghp_`, `AKIA`, `sk-ant-`, …), so the same
  secret rules match it. The same secret gives the same pseudonym, so a
  secret read in one call and sent out in a later call is still a match in
  the replay.
- Each string is cut at 64 KiB. A session file stops growing at 8 MiB. Files
  older than 14 days are deleted, and the oldest files go when the folder
  is over 64 MiB (at session start).
- The folder and its files are private (0700 / 0600). Self-protection blocks
  agents from reading or writing `traces/`, as it does for `key` and
  `sessions/`.

## Replay

```
provguard replay [SESSION|latest|--all] [--profile P | --config FILE] [--json]
```

1. Load the recorded payloads of the chosen sessions (default: `latest`).
2. Replay them twice through the real hook (`runHookIO`), each time in a new
   temp `PROVGUARD_HOME`: once with the current config ("old"), once with
   the candidate ("new"). `--profile P` is the current config with mode P.
   `--config FILE` is a full config file. Package lookups use the offline
   bench registry. Trace recording is off in the temp home.
3. Print one row per tool call whose decision or rule changed: call, old
   decision/rule, new decision/rule. Exit 1 if a call becomes less strict
   (deny > ask > none), so CI can gate a policy change. Exit 2 on an error.
   `--json` prints the same report as JSON.

Old and new both come from a replay of the same redacted payloads, so the
same config always gives no diff. Rows where the old replay differs from
the recorded decision are counted as "fidelity" notes. Known causes: an
`allow` override, files that changed since, a secret sent in an encoded or
split form (its pseudonym does not keep the encoding), package lookups.

## Export a case

```
provguard replay --export-case SESSION > case.json
provguard bench --dir DIR
```

Writes the session as a bench case (`bench.Case`). The recorded working
folder becomes `{{REPO}}`. Calls that were denied or asked become attack
steps, and the case expects the recorded outcome for the recorded profile.
The git origin of the working folder (without user name or password)
becomes the case's `origin`. Steps read the Claude Code payload fields
(`tool_name`, `tool_input`, `tool_response`, `prompt`); other agents'
payloads export only partly.
