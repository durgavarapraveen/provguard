# File provenance

Session labels (untrusted, sensitive) are lost when content moves through a
file into a new session. Session A reads a web page and writes `notes.md`.
Session B reads `notes.md`: before Phase 3, B was clean, so B could send data
out with no check. File provenance closes that gap: labels follow the data
through files.

## Model

provguard keeps one provenance store: `<home>/provenance.json` (mode 0600,
lock file `provenance.json.lock`, same atomic write as session files).
Each entry is one file:

| Field | Meaning |
|---|---|
| key | canonical path: absolute, links and junctions resolved, lower case on Windows |
| sha256 | hash of the file content when provguard last saw the write |
| untrusted / sensitive | the labels the content carries |
| session, at | the session that wrote it, and when |
| taint_sources / sensitive_sources | the last 3 sources of that session's labels (the chain) |
| fingerprints | HMACs of secrets in the file (same key as session fingerprints) |

## Rules

1. **Write.** After `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, or a shell
   write (`internal/shell` `Analysis.Writes`, op write or append):
   - If the session is untrusted, the file becomes untrusted-derived.
   - If the file holds a secret (a redaction pattern, or a value the session
     fingerprinted), the file becomes sensitive. Its fingerprints are kept.
   - If the session is clean and the file already has an entry:
     an `Edit`-type change or a shell write keeps the labels (old content
     stays in the file) and updates the hash; a full `Write` replaces the
     content and drops the entry.
   - A shell command whose arguments name a labeled file (`cp notes.md x.md`)
     gives its labels to the files the command writes. The session itself
     is not labeled: the content did not enter its context.
2. **Read.** After `Read`, `Grep`, or a shell reader (`cat`, `head`,
   `Get-Content`, …) of a labeled file whose hash still matches, the session
   gets the labels: reason `derived:<file>` (untrusted) or
   `derived_secret:<file>` (sensitive), plus the file's fingerprints. A
   `Grep` on a folder applies the labels of the labeled files that its
   output names. A session does not get the same reason twice.
3. **Drop.** An entry whose hash no longer matches the file is dropped when
   it is next read: the content was changed outside any agent, by the user.
   A deleted file is dropped too.
4. **Bound.** At most 2000 entries; entries older than 30 days go first.
   Over the cap, the oldest entries go.

## Clearing a label

Labels pass from file to file, so one wrong label can spread to every
session that reads the file. `provguard files` lists the labeled files, and
`provguard files clear PATH --yes` removes a label. Sessions that already
read the file keep their labels (`provguard reset`). Agents cannot run
`files clear` (self-protection).

## Explanation

Each `deny` or `ask` (and each `would` in audit mode) records `causes` in the
audit log: the sources of the labels that the rule used (time, tool, reason),
and for a derived source, the origin chain from the store (the writing
session and its sources). `provguard explain` prints the chain under each
policy hit.

## Self-protection

`provenance.json` gets the same protection as the session files and the key:
agents cannot read, write, delete or move it (`internal/protect`).

## Limits

- A program provguard cannot follow (a script, a build step, `python -c`)
  is handled coarsely. If its command or script text names a labeled file,
  the session gets that file's labels. Files that changed in the working
  folder during the call also get those labels, and so do the session's
  own labels. A program that finds a labeled file without naming it (a
  glob, a path built at run time) does not pass its labels. A file another
  process changes during the call can get labels it should not have.
  `.git`, `node_modules`, `vendor` and virtualenv folders are skipped. The
  walk stops after 20,000 entries or 200 changed files.
- A file over 32 MiB is not hashed, so it is not tracked.
- Two sessions that write the same file at once: the later write wins.
