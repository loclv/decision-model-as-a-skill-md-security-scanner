# CI examples

Examples that run the scanner in a pipeline.

| File | Use |
| --- | --- |
| [ci.yml](ci.yml) | GitHub Actions. Copy to `.github/workflows/skill-scan.yml`. |
| [gitlab-ci.yml](gitlab-ci.yml) | GitLab CI. Copy to `.gitlab-ci.yml`. |

## Before you use them

1. Add one API key as a secret or CI/CD variable:

   - `TYPESAFE_API_KEY` for Typesafe Jev (default).
   - `GEMINI_API_KEY` for Gemini Decisions. Also change `--provider jev` to `--provider gemini`.

2. Set the right permission for the SARIF upload (GitHub Actions only). The example asks for `security-events: write`.

3. Change the branch name `main` if your default branch is different.

## What the examples do

- They scan only skill folders with changed files (`--changed`). This keeps pull request checks small.
- They write a SARIF report (GitHub Actions) or a JSON report (GitLab CI).
- They exit with code 1 when a skill reaches the fail threshold. The default threshold is `block`.

## Notes

- To scan fixed skill folders on every run, replace `--changed ...` with the folder paths, for example `bun run scan ../skills`.
- Add `--no-send` for a fast static-only check. No API key is needed, but the model rules do not run.
- Use `--fail-on review` to fail on `review` findings too, or `--fail-on never` to report without failing the job.
- The scanner needs the checklist folder. The default is `../security-checklist` from `bun-script/`, which matches this repository layout. If you copy the scanner to another repository, keep the relative layout or pass `--checklist <dir>`.
