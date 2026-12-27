# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in this scanner (for example, a way to bypass static checks, leak unredacted secrets, escape a skill bundle boundary, or execute commands unexpectedly), please **do not** open a public issue with exploit details.

Instead, report it privately via GitHub Security Advisories or by contacting the maintainer directly through the repository's profile. Include:

- A clear description of the issue and potential impact
- Steps or a minimal sample skill to reproduce it
- Which implementation is affected (`bun-script/`, `goose-script/`, or `security-checklist/`)

## Security Notes

- **Redaction before API calls**: Both implementations redact recognized credentials and email addresses before sending text to a decision model API (unless `--no-redact` is passed).
- **Gemini free tier**: Use a paid-tier `GEMINI_API_KEY` when scanning private skills, as Google may use free-tier input to improve its products.
- **Test fixtures**: All sample cases in `security-checklist/cases.json` use the reserved `.test` TLD and never contact real servers.
