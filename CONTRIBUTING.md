# Contributing

Thanks for contributing to `decision-model-as-a-skill-md-security-scanner`.

## Repository Layout

- `security-checklist/` — shared `questions.json` checklist and `cases.json` evaluation suite.
- `bun-script/` — TypeScript/Bun CLI and library implementation.
- `goose-script/` — Goose native port with a minimal POSIX C sidecar (`sys.c`).
- `ci-examples/` — ready-to-copy GitHub Actions and GitLab CI workflows.

## Development & Verification

### Checklist (`security-checklist/`)

If you change `bun-script/scripts/build-cases.ts`, regenerate `security-checklist/cases.json`:

```bash
cd bun-script
bun run cases:build
```

Keep rules and questions in `security-checklist/questions.json` clear and reviewable without reading code.

### Bun implementation (`bun-script/`)

```bash
cd bun-script
bun install
bun test              # unit tests (no API key required)
bun run type          # TypeScript check
bun run lint          # Biome lint and format check
bun run cases         # static-only checklist cases
```

### Goose implementation (`goose-script/`)

```bash
cd goose-script
goose check main.goose
goose build main.goose
./skill-scan cases    # should match bun-script static case parity
```

## Pull Requests

- Keep changes focused and well-tested.
- Add or update unit tests when changing static analysis, bundling, redaction, or provider retry behavior.
- Never commit API keys, `.env` files, or built binaries (`goose-script/skill-scan`).
- If you change a checklist rule or static heuristic, keep `bun-script/` and `goose-script/` in sync.
