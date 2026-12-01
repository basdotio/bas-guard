<!-- SPDX-License-Identifier: MIT -->
# 155 — Release record v0.41.0: P-152, P-153, P-154

- **Source**: the maintainer asked for the release record ("起草发版记录", 2026-12-01), after P-154 was merged. A
  release does not go through a proposal; this file is only the record.
- **Includes**: P-152 (PR #179), P-153 (PR #180) and P-154 (PR #181), all in the static rules. Nothing else merged
  since v0.40.0, and no pull request is open.
- **Branch**: `p/155-release-0.41.0`

## Why minor

No flag, exit code, config key or JSON field is new or changed meaning. But the same input can now produce findings
it did not, and two rule IDs are new: the rule table goes from 98 to 100.

**P-152** reads three setup steps a skill writes in plain text. `FS-006` (new, high) is a `chmod` that gives other
users read on a file that holds a secret; `FS-007` (new, high) is a shell startup file truncated and rewritten;
`SUP-006` reads pip's second index as it reads the first and judges every index a line names. It also stops reporting
`download.pytorch.org` and `pypi.nvidia.com`, the two vendors' own wheel indexes.

**P-153** puts `.credentials.json`, the file Claude Code keeps its own login tokens in, on the list of names the scan
refuses to read. An instruction file's import of it was read, hashed into the report and handed to the judge at
100/100; it is refused and scored (`EXFIL-005` high), as is a `SKILL.md` linked to it. This closes
[issues/025](../../../issues/025-credentials-json-not-a-credential.md).

**P-154** makes the same file a credential to the exfiltration chain (`EXFIL-001`, `EXFIL-003`): a script that read
it and posted it to any host was no finding. And a file that reads a credential store named outright (`.ssh/`, `.aws/`,
`/etc/passwd`, a private key, a wallet's key store, the token file) no longer takes the "sent to its own service"
downgrade, which one line naming a key after the destination used to buy.

A gate that passed can fail on upgrade, and one that failed on a PyTorch install command can pass.

How often, as the three proposals measured it, static at threshold high:

| | malicious flagged | benign flagged | hard negatives |
|---|---|---|---|
| P-152, corpus `ed3c871b` | 253 → 264 of 749 | 341 → 340 of 4,534 | 4 → 4 of 19 |
| P-153 and P-154, corpus `e5580770` | 275 → 275 of 779 | 340 → 340 of 4,534 | 4 → 4 of 19 |

The second row is two proposals that change no sample: no corpus, held-out or fresh sample is written the way they
read. The move from 264 of 749 to 275 of 779 between the rows is the corpus, which gained 30 servers, not the rules.
On real skills (SkillMD-138K, 138,133 `SKILL.md` files): P-152 adds `FS-007` on 1 text and `SUP-006` on 6, and takes
`SUP-006` off 17 that install PyTorch from its own index; P-153 changes none of the 20 that name the token file; P-154
changes findings on 9 of the 853 that name a credential store, and none of them becomes blocked.

With `--llm`, one thing moves: on the server pass a `credential-read` vote on a file that reads the token file, or a
credential store beside a named key going to its own service, keeps its weight (P-154). No stored answer of the
measured sets is affected and no judge run was made. What the judge is sent does not change.

`rules` `6ed8b90f6b4f` → `b50dafb2723f` (`rulesEpoch` 30 → 33: P-152 took 31, P-153 32, P-154 33, in merge order);
`judge-prompt` `9cd57da1a4bd` and `judge-excerpt` 10 unchanged.

## Changelog

`CHANGELOG.md`, entry **v0.41.0 (2026-12-01)**. The three entries under `## Unreleased` move under the version as
written, each with its author and day (P-141), in the order they were merged. The release adds a headline, a summary
paragraph and an upgrade note for CI gates. `## Unreleased` stays, empty.

## What changed where

| Place | Before | After |
|---|---|---|
| `plugin/.claude-plugin/plugin.json` `version` | `0.40.0` | `0.41.0` |
| `.claude-plugin/marketplace.json` plugin entry `version` | `0.40.0` | `0.41.0` |
| `CHANGELOG.md` | three entries under `## Unreleased`; range up to v0.40.0 | `## Unreleased` empty; range up to v0.41.0, the entry above first |
| Index rows 152, 153 and 154 and their Done | `pending release`; `Released: pending` | `v0.41.0`; `Released: v0.41.0`; P-152's merge date |
| Index: a row for this record | — | added |
| git tag `v0.41.0` | — | on the `main` commit this PR's merge produces |

## After the tag

The release workflow publishes the six npm packages and the GitHub release. Check that all six reach `0.41.0` and that
the release lists `bas-guard-*`, `aguard-*` and `SHA256SUMS.txt`. The registry can take some twenty minutes to show a
new version on every package; a version page that answers 404 in that time is the registry, not the workflow.

None of the three proposals made a judge run, so there is no raw archive to attach. Their static records are in the
tree: `baselines/results/aguard/2026-11-26-p152-*`, `2026-12-01-p153-*` and `2026-12-01-p154-*`.

## Done

```
Merged: PR #182 (find the date and the sha with git log --grep P-155 after the merge)
Released: v0.41.0
Evidence: make verify: all gates passed on the branch
Evidence: bas-guard version on main 0c6deac before this branch: rules=b50dafb2723f judge-prompt=9cd57da1a4bd judge-excerpt=10; v0.40.0 prints rules=6ed8b90f6b4f and the same two judge identifiers
Evidence: the three entries under v0.41.0 are byte for byte the entries main 0c6deac held under Unreleased
Evidence: of what a user installs or runs, v0.40.0..0c6deac touches internal/collect and internal/detect only (git diff --stat v0.40.0 0c6deac -- cmd internal plugin npm hack/github-action.yml)
Evidence: docs/rules.md on main 0c6deac counts 100 rule IDs; at v0.40.0 it counts 98
Evidence: no judge run in P-152, P-153 or P-154; no archive
```
