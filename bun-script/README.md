# skill-md-security-scanner

Scan AI agent skill folders (`SKILL.md` plus every bundled file) with a security checklist and a decision model as the judge.

The scanner can run locally, in a backend, or in a CI/CD pipeline.

## Install

```bash
bun i
cp .env.example .env
```

Set one API key in `.env` (Bun loads it automatically) or pass it as an option:

| Provider | Key | Endpoint override |
| --- | --- | --- |
| Typesafe Jev (default) | `TYPESAFE_API_KEY` | `TYPESAFE_API_URL` |
| Gemini Decisions API | `GEMINI_API_KEY` | `GEMINI_API_URL` |

Use a paid-tier Gemini key: Google may use free-tier input to improve its products.

## Commands

```bash
bun run scan <paths...> [options]   # scan skill folders or SKILL.md files
bun run cases [options]             # run security-checklist/cases.json
bun run rules [options]             # list checklist rules and operands
bun run index.ts help               # full option list
bun test                            # unit tests (no API key needed)
```

### Scan

```bash
bun run scan ./my-skill
bun run scan ./my-skill --provider gemini --model gemini-decision-2
bun run scan ./skills --format sarif --output results.sarif
bun run scan ./my-skill --format json
bun run scan ./my-skill --no-send            # static rules only
bun run scan ./my-skill --dump               # print API request bodies, do not call
bun run scan --changed --root .. --base HEAD # skills touched by git changes
```

Useful options:

| Option | Meaning |
| --- | --- |
| `--provider <jev\|gemini>` | Decision API (default `jev`) |
| `--model <id>` | Model id (default: provider default) |
| `--checklist <dir>` | Checklist folder (default `../security-checklist`) |
| `--format <text\|json\|sarif>` | Report format (default `text`) |
| `--output <file>` | Write the report to a file |
| `--fail-on <block\|review\|never>` | Status that gives exit code 1 (default `block`) |
| `--skip-rule <id>` | Skip a rule; repeat or comma-separate |
| `--max-requests <n>` | Requests per skill before `too_large` (default 12) |
| `--concurrency <n>` | Parallel API requests per skill (default 3) |
| `--no-redact` | Keep secrets and emails in the text sent to the model |
| `--api-key <key>` / `--url <url>` | Override env values |

Exit codes:

- `0` — no skill reached the fail threshold
- `1` — a skill reached the fail threshold, or a case failed
- `2` — usage error or API failure

### Cases

`cases` scans the malicious and safe sample skills in `security-checklist/cases.json`. Only the rules listed on each case apply. Each case checks the resulting status against its expected status.

```bash
bun run cases
bun run cases --send
bun run cases --send --filter obfuscation
bun run cases --send --format json
```

Without `--send`, only static rules run, so cases that need the model are reported as failures. Use `--send` to check the checklist against a decision model.

Rebuild the cases file after editing `scripts/build-cases.ts`:

```bash
bun run cases:build
```

## CI/CD

The CLI returns exit codes and can write JSON or SARIF. Example GitHub Actions step:

```yaml
- uses: oven-sh/setup-bun@v2
- run: bun install --frozen-lockfile
  working-directory: bun-script
- run: >
    bun run scan --changed --root .. --base origin/${{ github.base_ref }}
    --provider jev --format sarif --output skill-scan.sarif
  working-directory: bun-script
  env:
    TYPESAFE_API_KEY: ${{ secrets.TYPESAFE_API_KEY }}
```

`--changed` scans only skill folders that hold changed files, which keeps pull request checks small. Use `--no-send` for a fast static-only check.

## Backend use

Import the library from `src/index.ts`:

```ts
import {
	bundleFromDir,
	bundleFromFiles,
	loadChecklist,
	PROVIDERS,
	scanSkill,
} from './src'

const checklist = await loadChecklist()
const bundle = await bundleFromDir('/path/to/skill')
// Or build from uploaded files: bundleFromFiles('upload', { 'SKILL.md': text })

const result = await scanSkill(bundle, {
	checklist,
	provider: PROVIDERS.jev,
	send: true,
	apiKey: process.env.TYPESAFE_API_KEY,
})

console.log(result.status, result.findings)
```

`scanSkill` never throws for API errors. It sets `status: 'error'` and fills `error`. Pass `opts.call` to replace the network call (for example in tests).

## How it works

1. **Bundle** (`src/bundle.ts`) reads the skill folder without following symbolic links. It skips nested skill folders and ignored folders.
2. **Analyze** (`src/analyze.ts`) measures static facts: invisible Unicode, hidden tag characters, filler, encoded blobs, encrypted archives, opaque binaries, symlink escapes, frontmatter hooks and broad tool grants. It decodes hidden text into `revealed` and removes secrets and emails before sending.
3. **Request** (`src/scan.ts`) splits large skills into requests that fit the provider token limits. Each request repeats the name, description and file list.
4. **Judge** (`src/providers.ts`) calls the decision API with the checklist questions. Each provider converts the shared request to its own API shape.
5. **Rules** (`src/checklist.ts`) combine the model answers and static facts. Each rule is `clear`, `finding` or `unsure`.
6. **Report** (`src/report.ts`) builds text, JSON and SARIF output.

The checklist data lives in [../security-checklist/questions.json](../security-checklist/questions.json). Edit it there, then run `bun run rules` and `bun run type` to check it.
