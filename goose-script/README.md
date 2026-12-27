# skill-md-security-scanner (Goose)

A Goose port of the AI agent `SKILL.md` security scanner in [`../bun-script/`](../bun-script). It shares the same checklist and sample cases in [`../security-checklist/`](../security-checklist).

## Requirements

- [Goose](https://github.com/aardappel/goose) (`goose v2026.6+`)
- A C compiler (for compiling `sys.c` via `main.build` — handled automatically by `goose run` and `goose build`)
- `curl` on `PATH` (used via `fork`/`execvp`, no shell, only when calling a decision API)
- `git` on `PATH` (only for `--changed`)

## Run or Build

Run directly with Goose:

```bash
cd goose-script
goose run main.goose -- scan /path/to/skill
goose run main.goose -- scan /path/to/skill --no-send
goose run main.goose -- scan /path/to/skill --format sarif --output results.sarif
goose run main.goose -- cases
goose run main.goose -- rules
```

Or build a standalone binary (`./skill-scan`):

```bash
cd goose-script
goose build main.goose
./skill-scan scan /path/to/skill
./skill-scan scan /path/to/skill --provider gemini
```

## API Keys

Set the key in your environment or pass `--api-key`:

| Provider | Env var | Endpoint override |
| --- | --- | --- |
| Typesafe Jev (default) | `TYPESAFE_API_KEY` | `TYPESAFE_API_URL` |
| Gemini Decisions API | `GEMINI_API_KEY` | `GEMINI_API_URL` |

## Exit Codes

- `0` — no skill reached the fail threshold
- `1` — a skill reached the fail threshold, or a case failed
- `2` — usage error or API failure
