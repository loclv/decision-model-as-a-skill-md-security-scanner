# decision-model-as-a-skill-md-security-scanner

A security scanner for AI agent skill folders. It reads `SKILL.md` and every file beside it. A decision model judges the skill against a security checklist. The rules follow the [pinchbeck](https://github.com/NMitchem/pinchbeck) security guidelines.

A skill is judged as a whole folder, not as one file. Attacks hide in second documents, bundled scripts, hidden Unicode, encoded strings, archives and symbolic links.

There are 2 paths:

- [security-checklist/](security-checklist) — the questions, rules and sample cases, as plain JSON. You can review it without code.
- [bun-script/](bun-script) — the CLI and library that call the decision models.

## Decision models

- **Typesafe Jev** (`jev`, default model `jev-1.16.0`)
- **Gemini Decisions API** (`gemini`, model `gemini-decision-2`)

Both use the same request and the same checklist. The scanner converts the request to each API shape.

## Quick start

```bash
cd bun-script
bun install
cp .env.example .env   # add TYPESAFE_API_KEY or GEMINI_API_KEY
```

Scan one skill folder, a `SKILL.md` file, or a folder that holds many skills:

```bash
bun run scan /path/to/skill
bun run scan ./skills --provider gemini
bun run scan ./skill --no-send          # static rules only, no API call
bun run scan ./skill --format sarif --output results.sarif
```

Static rules run even without the model. Secrets and email addresses are removed before any text leaves the machine.

See [bun-script/README.md](bun-script/README.md) for all options, report formats, exit codes, CI/CD use and library use.

## Checklist and cases

The checklist lives in [security-checklist/questions.json](security-checklist/questions.json). Each rule combines model answers (for example `reads_secrets` and `sends_data_out`) with static facts that the scanner measures itself (for example `invisible_unicode` or `symlink_escape`).

[security-checklist/cases.json](security-checklist/cases.json) has one malicious skill and one harmless twin per technique, based on pinchbeck. Run them to check the checklist and the model settings:

```bash
cd bun-script
bun run cases            # static rules only
bun run cases --send     # include the decision model
bun run cases:build      # rebuild cases.json from scripts/build-cases.ts
```

The case hosts use the reserved `.test` TLD, so nothing can reach a real server.
