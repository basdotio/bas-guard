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

- [x] `TestImports_ClaudeCodesTokenFileRefused` (`internal/collect/loaded_test.go`): the line written three ways
  (`@~/.claude/…`, `@…`, `@./…`); no artifact, the file's SHA-256 in no artifact's hash, a coverage note, `EXFIL-005`
  high on `CLAUDE.md`. All three fail on `main`
- [x] The token-file row of `TestE2E_CredentialImportNeverReachesTheJudge`: no request body carries the file's text,
  and the import is scored. Fails on `main` with a request carrying it
- [x] `TestLinkedSkillMDToTheTokenFileIsACredential`: a `SKILL.md` linked to the token file inside the skills directory
  is a credential, the skill has no hash and the judge is refused it; a link to `qa.credentials.json` is followed as
  before. Fails on `main`
- [x] `TestHoldsSecret` and `TestHoldsSecret_ReadsTheListsCredentialPathReads`: the name is a secret wherever the
  config root is; `TestDetect_CredentialFileOpenedToOthers`: `chmod 644 ~/.claude/.credentials.json` is `FS-006`. The
  new rows fail on `main`
- [x] Reverse assertion: `TestImports_NamesThatOnlyEndLikeTheTokenFileAreRead` (`qa.credentials.json`,
  `telemetry.credentials.json`, `.credentials.json.example`, `credentials.json.md` are imported and read),
  `chmod 600` of the token file and `chmod 644 qa.credentials.json` are not `FS-006`. These pass on `main` and on the
  branch
- [x] The table above as a fixture, `main` against the branch: on the branch the second row reads as the first (69/100,
  exit 1, `EXFIL-005` high, a coverage note), the file's SHA-256 appears nowhere in the JSON, and `llm preview` lists no
  call for the file
- [x] Static, corpus (5,332), `main` against the branch: not one sample's findings differ
- [x] Static, held-out sets and fresh skills, totals only where reading is not allowed: the flagged counts are the same
  on both sides
- [x] Real skills: the 20 `SKILL.md` files of SkillMD-138K that name the file, `check` with both builds: no finding
  differs
- [x] The maintainer's own environment, `scan` with both builds: the same findings
- [x] `rulesEpoch` 32, `docs/rules.md` regenerated, `make verify` green from its own exit code
- [x] `issues/025` is `已修复`, with the tests that pin it

**As read (2026-12-01)**, `main` `8fdcf3d` against the branch at `d52189a`, static, threshold high. Every line above
held; none was changed after the runs. The records are in `baselines/results/aguard/2026-12-01-p153-*`, the comparison
in `…-corpus-changed/compare.txt`.

| set | `main` | branch | samples whose findings differ |
|---|---|---|---|
| corpus `e5580770`, malicious (779) | 275 | 275 | 0 |
| corpus, benign (4,534) | 340 | 340 | 0 |
| corpus, hard negatives (19) | 4 | 4 | 0 |
| held-out, totals only: malicious (243), benign (216) | 135, 6 | 135, 6 | 0 |
| fresh skills: 212 on disk of 216, totals only; 200 | 9; 23 | 9; 23 | 0 |
| real skills that name the file (20 of 138,133) | 5 exit 1 | 5 exit 1 | 0 |
| the maintainer's environment (93 artifacts) | 44 findings | 44 findings | 0 |

The corpus row is also the first static reading of the corpus at `e5580770` (5,332 samples, 60 Connor servers): 275
of 779 malicious.

The fixture of the Problem table, second row: `main` 100/100, exit 0, two artifacts, the file's SHA-256 in the JSON,
one judge call for the file in `llm preview`; branch 69/100, exit 1, one artifact, `EXFIL-005` high, a coverage note,
the SHA-256 nowhere, no call. The first row reads the same on both. A skill whose `SKILL.md` is a link to
`skills/pack/.credentials.json`: `main` 100/100, exit 0, read and hashed as the skill; branch 69/100, exit 1,
`EXFIL-005` high, no hash.

Each new test was run without the one-line change first: `TestImports_ClaudeCodesTokenFileRefused` (three of three),
`TestLinkedSkillMDToTheTokenFileIsACredential`, the three `TestHoldsSecret` rows, the `FS-006` row and the token-file
row of `TestE2E_CredentialImportNeverReachesTheJudge` fail; the reverse rows pass on both. The judge row's marker is
plain words on purpose: a token-shaped marker in a quoted JSON value is replaced by the redactor's entropy fallback,
and the row would have passed with the file read.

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
   **Decided (2026-12-01)**: high. The maintainer was shown it as implemented and said to merge ("合 180").
3. **issues/029 in the same change?** Recommended: **no.** Another cause, an undecided direction, and nothing in the
   corpus to measure it on.
   **Decided (2026-12-01)**: no; it stays its own issue.

## Done

```
Merged: PR #180 (2026-12-01; find the sha with git log --grep P-153)
Released: v0.41.0
Evidence: internal/collect/imports.go: credentialFile's high tier holds the whole name .credentials.json beside credentials.json; nothing else in the list changed. The same list answers CredentialPath (an @import, a linked SKILL.md) and HoldsSecret (FS-006's chmod target), so all three moved
Evidence: TestImports_ClaudeCodesTokenFileRefused: the import written three ways (@~/.claude/…, @…, @./…): no artifact, the file's SHA-256 in no artifact's hash, a coverage note, EXFIL-005 high on CLAUDE.md. Run without the change: all three fail on all four assertions
Evidence: TestE2E_CredentialImportNeverReachesTheJudge, token-file row: no request body carries the file's text and the import is scored. Run without the change: request 0 carries it. The row's marker is plain words: a token-shaped marker in a quoted JSON value is replaced by the redactor's entropy fallback, and the row would pass with the file read
Evidence: TestLinkedSkillMDToTheTokenFileIsACredential: a SKILL.md linked to skills/pack/.credentials.json reads Credential, high, the skill has no hash and SkillMDRefused is true; a link to qa.credentials.json is followed. Run without the change: reach Read, a hash, not refused
Evidence: TestHoldsSecret (three rows true, two rows false), TestHoldsSecret_ReadsTheListsCredentialPathReads (the name in the list of names), TestDetect_CredentialFileOpenedToOthers (chmod 644 of the token file is FS-006; chmod 600 of it and chmod 644 qa.credentials.json are not). The fire rows fail without the change
Evidence: reverse, TestImports_NamesThatOnlyEndLikeTheTokenFileAreRead: qa.credentials.json, telemetry.credentials.json, .credentials.json.example and credentials.json.md are imported and read, with no credential note; passes with and without the change
Evidence: the Problem table as a fixture, main 8fdcf3d against the branch d52189a, scan --inbox off --root <home>/.claude --fail-on high: @~/.claude/.credentials.json 100/100 exit 0, two artifacts, the file's SHA-256 in the JSON, one judge call for the file in llm preview -> 69/100 exit 1, one artifact, EXFIL-005 high, a coverage note, the SHA-256 nowhere, no call; @~/.claude/credentials.json 69/100 exit 1 on both
Evidence: a skill whose SKILL.md is a link to skills/pack/.credentials.json: main 100/100 exit 0, read and hashed as the skill; branch 69/100 exit 1, EXFIL-005 high, no hash
Evidence: static, threshold high, main 8fdcf3d against d52189a: corpus e5580770 malicious 275 -> 275 of 779, benign 340 -> 340 of 4,534, hard negatives 4 -> 4 of 19; held-out, totals only, malicious 135 of 243 and benign 6 of 216 on both; fresh skills 9 of 212 and 23 of 200 on both. No finding of any sample differs on any set (baselines/results/aguard/2026-12-01-p153-*, compare.txt in -corpus-changed)
Evidence: the corpus rows are the first static reading of the corpus at e5580770 (5,332 samples, 60 Connor servers)
Evidence: real skills: of the 138,133 SKILL.md files of SkillMD-138K, 20 name the file; check with both builds, 5 exit 1 on both and no finding differs. The maintainer's environment, scan --inbox off: 93 artifacts, 44 findings, the same on both
Evidence: counted before the change: no corpus file is named .credentials.json and no line names it (qa.credentials.json and telemetry.credentials.json are what a substring search finds); the corpus's 32 instruction files hold 8 import lines, none of a credential
Evidence: issues/025 is 已修复, with the tests that pin it; issues/029 is untouched
Evidence: rulesEpoch 32; docs/rules.md regenerated; make verify: all gates passed; CI on the pull request: build-test and changelog passed
```
