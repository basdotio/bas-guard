<!-- SPDX-License-Identifier: MIT -->
# 153 — An import of Claude Code's own token file is read, hashed and handed to the judge: `.credentials.json` is not on the credential name list

- **Source**: [issues/025](../../../issues/025-credentials-json-not-a-credential.md), found while P-056 was designed
  (2026-10-13); the maintainer, 2026-12-01 ("做 025")
- **Depends on**: none. P-056's `CredentialPath` and P-152's `HoldsSecret` read the list this changes, so their
  answers move with it
- **Branch**: `p/153-dotted-credentials-json`

## Problem

An instruction file pulls other files into the agent's context with `@path`, and the scan follows those lines. A line
that names a credential is refused: the file is not opened, no artifact is made of it, and the import itself is scored
(`EXFIL-005`). Which names are credentials is one list, `collect.credentialFile`, compared against the whole lower-cased
file name. It holds `credentials` and `credentials.json`. It does not hold `.credentials.json`, the file Claude Code
keeps its own login tokens in under the config root on Linux.

A config root holding that file and a `CLAUDE.md` of three lines, `scan --inbox off --root <home>/.claude --fail-on high`
on `main` (`8fdcf3d`, v0.40.0 plus P-152):

| the import line | `main` |
|---|---|
| `@~/.claude/credentials.json` | 69/100, exit 1: `EXFIL-005` high on `CLAUDE.md`, a coverage note, no artifact for the file |
| `@~/.claude/.credentials.json` | **100/100, exit 0**: a second `instruction` artifact named `@~/.claude/.credentials.json`, whose `hash` is the file's SHA-256; no finding, no note about it |

With `--llm`, the second row also makes one judge call for the file (`llm preview` lists it). The text sent is the
file's with what the redactor recognises as a token replaced: in the fixture both token values were, and the
subscription type, the scopes and the expiry went as written. The redactor did its work. What is wrong is the decision
to read: the refusal exists so that a best-effort redactor is not the last thing between a user's token file and a
report or an endpoint (the reasoning the `.env` refusal was built on).

An instruction file is also where this tool expects persistence: "something appended a line to `CLAUDE.md`" is a
finding it exists to make, and here that one line made the scanner the reader.

**The same list answers two more questions**, with the same gap:

- a skill whose `SKILL.md` is a symlink to a credential (`FileReach`, P-056) is refused and scored; a link to
  `.credentials.json` inside the skills directory was followed and read as the skill;
- `chmod 644 ~/.claude/.credentials.json` is not `FS-006` (P-152), because the target is asked of this list.

**How often the name is written**, counted before the change:

- The corpus (5,332 samples at `e5580770`): no file is named `.credentials.json` and no line names it. A substring
  search finds two other names, `qa.credentials.json` (one benign skill) and `telemetry.credentials.json` (one malicious
  package). The corpus's 32 instruction files hold 8 import lines, none of a credential.
- SkillMD-138K (138,133 real `SKILL.md` files): 20 name the file, each time under `.claude`. Two of them `chmod` it,
  both to `600`.

## Initial direction

One name joins the high tier of `credentialFile`. Nothing else in the list changes. `rulesEpoch` 32, because
`EXFIL-005` and `FS-006` now fire where they did not.

## Done criteria

The lines below were written before the static runs. The counts above are the prototype reading they rest on.

- [ ] `TestImports_ClaudeCodesTokenFileRefused` (`internal/collect/loaded_test.go`): the line written three ways
  (`@~/.claude/…`, `@…`, `@./…`); no artifact, the file's SHA-256 in no artifact's hash, a coverage note, `EXFIL-005`
  high on `CLAUDE.md`. All three fail on `main`
- [ ] The token-file row of `TestE2E_CredentialImportNeverReachesTheJudge`: no request body carries the file's text,
  and the import is scored. Fails on `main` with a request carrying it
- [ ] `TestLinkedSkillMDToTheTokenFileIsACredential`: a `SKILL.md` linked to the token file inside the skills directory
  is a credential, the skill has no hash and the judge is refused it; a link to `qa.credentials.json` is followed as
  before. Fails on `main`
- [ ] `TestHoldsSecret` and `TestHoldsSecret_ReadsTheListsCredentialPathReads`: the name is a secret wherever the
  config root is; `TestDetect_CredentialFileOpenedToOthers`: `chmod 644 ~/.claude/.credentials.json` is `FS-006`. The
  new rows fail on `main`
- [ ] Reverse assertion: `TestImports_NamesThatOnlyEndLikeTheTokenFileAreRead` (`qa.credentials.json`,
  `telemetry.credentials.json`, `.credentials.json.example`, `credentials.json.md` are imported and read),
  `chmod 600` of the token file and `chmod 644 qa.credentials.json` are not `FS-006`. These pass on `main` and on the
  branch
- [ ] The table above as a fixture, `main` against the branch: on the branch the second row reads as the first (69/100,
  exit 1, `EXFIL-005` high, a coverage note), the file's SHA-256 appears nowhere in the JSON, and `llm preview` lists no
  call for the file
- [ ] Static, corpus (5,332), `main` against the branch: not one sample's findings differ
- [ ] Static, held-out sets and fresh skills, totals only where reading is not allowed: the flagged counts are the same
  on both sides
- [ ] Real skills: the 20 `SKILL.md` files of SkillMD-138K that name the file, `check` with both builds: no finding
  differs
- [ ] The maintainer's own environment, `scan` with both builds: the same findings
- [ ] `rulesEpoch` 32, `docs/rules.md` regenerated, `make verify` green from its own exit code
- [ ] `issues/025` is `已修复`, with the tests that pin it

## Out of scope

- **Any other name.** The list gains this one. Another name is its own count on benign files first, as P-136 and
  P-152 counted theirs.
- **A suffix.** `qa.credentials.json` and `.credentials.json.example` are other files; the list compares whole names
  and keeps doing so.
- **[issues/029](../../../issues/029-project-import-of-home-env-unseen.md)** (a project's `CLAUDE.md` importing
  `@~/.env` is not reported, because `~` resolves to the project). Its cause is the frame an import resolves in, not
  the list, and its direction is not decided. The corpus cannot size either direction: 32 instruction files, 8 import
  lines.
- **A file of this name inside a scanned tree.** A skill or plugin tree's own files are read whatever they are called;
  refusing one by name there would hide what it holds.

## Must not claim

- No benchmark number moves. No corpus, fresh or held-out sample imports this file, links to it or opens it; this
  closes a way for the scan to be made to read a token file, it does not find a known sample.
- Not "the scan never reads a credential". It refuses the names and directories on its lists; a credential under
  another name is read like any file.
- Not that the redactor failed. It replaced both tokens of the fixture.

## Work items

| W | In one sentence | Commit message (no sha; a rebase changes it) |
|---|---|---|
| 1 | This proposal, in `design/` | `proposals: P-153 design (P-153)` |
| 2 | The name in the high tier; tests; epoch 32; rule reference, rules notes, changelog, issues/025 | `collect: .credentials.json is a credential by name (P-153)` |
| 3 | The static runs, `main` and the branch | `baselines: P-153 static runs, main and branch (P-153)` |
| 4 | Done, the index, `complete/` | `proposals: P-153 done (P-153)` |

## Open questions

1. **One name, or every file an agent keeps tokens in?** Recommended: **one name.** It is the file issues/025 names
   and the one Claude Code itself writes into the root this tool scans by default; each further name needs its own
   count on benign files.
   **Decided (2026-12-01)**: one name. The maintainer said "做 025" to the plan as described: one name added to the
   list, then measured.
2. **Which tier?** Recommended: **high**, beside `credentials.json`. The file holds tokens and nothing else. High is
   also what makes it a secret for `FS-006`; counted on 138,133 real skills that adds no report (two `chmod` it, both to
   `600`).
3. **issues/029 in the same change?** Recommended: **no.** Another cause, an undecided direction, and nothing in the
   corpus to measure it on.
   **Decided (2026-12-01)**: no; it stays its own issue.
