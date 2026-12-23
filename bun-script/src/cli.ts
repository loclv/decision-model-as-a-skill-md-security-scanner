/**
 * Command line interface:
 *
 *   bun run index.ts scan <paths...> [options]
 *   bun run index.ts cases [options]
 *   bun run index.ts rules [options]
 *
 * Exit codes: 0 = below the fail threshold, 1 = threshold reached or a case
 * failed, 2 = usage error or the API call failed.
 */
import { join, resolve } from 'node:path'
import {
	bundleFromDir,
	bundleFromFiles,
	findSkills,
	skillsForChangedFiles,
} from './bundle'
import type { FileInput } from './bundle'
import {
	DEFAULT_CHECKLIST_DIR,
	type Checklist,
	loadChecklist,
} from './checklist'
import { isProviderId, PROVIDERS, type Provider } from './providers'
import { formatText, toJsonReport, toSarif } from './report'
import {
	scanSkill,
	STATUS_RANK,
	type ScanOptions,
	type SkillResult,
} from './scan'

class UsageError extends Error {}

const VERSION = '0.1.0'

const VALUE_FLAGS = new Set([
	'provider',
	'model',
	'checklist',
	'api-key',
	'url',
	'format',
	'output',
	'fail-on',
	'skip-rule',
	'max-requests',
	'concurrency',
	'base',
	'root',
	'cases',
	'filter',
])
const BOOL_FLAGS = new Set([
	'no-send',
	'send',
	'dump',
	'changed',
	'redact',
	'no-redact',
	'help',
	'version',
])
const COMMANDS = new Set(['scan', 'cases', 'rules', 'help'])

interface Parsed {
	command: 'scan' | 'cases' | 'rules' | 'help'
	positionals: string[]
	values: Map<string, string[]>
	bools: Set<string>
}

const parse = (argv: string[]): Parsed => {
	const p: Parsed = {
		command: 'scan',
		positionals: [],
		values: new Map(),
		bools: new Set(),
	}
	let sawCommand = false
	for (let i = 0; i < argv.length; i++) {
		const arg = argv[i] as string
		if (!arg.startsWith('-') || arg === '-') {
			if (!sawCommand && COMMANDS.has(arg)) {
				p.command = arg as Parsed['command']
				sawCommand = true
			} else p.positionals.push(arg)
			continue
		}
		const body = arg.replace(/^--?/, '')
		const eq = body.indexOf('=')
		const name = eq === -1 ? body : body.slice(0, eq)
		const inline = eq === -1 ? undefined : body.slice(eq + 1)
		if (name === 'h') {
			p.bools.add('help')
			continue
		}
		if (name === 'v') {
			p.bools.add('version')
			continue
		}
		if (BOOL_FLAGS.has(name)) {
			if (inline !== undefined) throw new UsageError(`--${name} takes no value`)
			p.bools.add(name)
			continue
		}
		if (!VALUE_FLAGS.has(name))
			throw new UsageError(`unknown option: --${name}`)
		let value = inline
		if (value === undefined) {
			value = argv[++i]
			if (value === undefined) throw new UsageError(`--${name} needs a value`)
		}
		const list = p.values.get(name) ?? []
		list.push(value)
		p.values.set(name, list)
	}
	return p
}

const lastValue = (p: Parsed, name: string): string | undefined =>
	p.values.get(name)?.at(-1)

const positiveInt = (p: Parsed, name: string): number | undefined => {
	const raw = lastValue(p, name)
	if (raw === undefined) return undefined
	const n = Number(raw)
	if (!Number.isInteger(n) || n < 1)
		throw new UsageError(`--${name} must be a positive integer`)
	return n
}

const HELP = `skill-md-security-scanner ${VERSION}

Scan AI agent skill folders (SKILL.md and every bundled file) with a security
checklist and a decision model as the judge.

Usage:
  bun run index.ts scan [paths...] [options]
  bun run index.ts cases [options]
  bun run index.ts rules [options]

scan paths:
  skill folder, a SKILL.md file, or a folder that holds SKILL.md files.
  With no paths, use --changed to scan skills touched by git changes.

Options:
  --provider <jev|gemini>   Decision API (default: jev)
  --model <id>              Model id (default: provider default)
  --checklist <dir>         Checklist folder (default: ../security-checklist)
  --api-key <key>           API key (default: TYPESAFE_API_KEY or GEMINI_API_KEY)
  --url <url>               Override the API endpoint (env: *_API_URL)
  --no-send                 Static rules only; do not call the API
  --format <text|json|sarif>  Report format (default: text)
  --output <file>           Write the report to a file (default: stdout)
  --fail-on <block|review|never>  Exit 1 at this status (default: block)
  --skip-rule <id>          Skip a rule; repeat or comma-separate
  --max-requests <n>        Requests per skill before marking it too large (default: 12)
  --concurrency <n>         Parallel API requests per skill (default: 3)
  --no-redact               Do not remove secrets and emails before sending
  --changed                 Scan skills changed in git
  --base <ref>              Git base for --changed (default: HEAD)
  --root <dir>              Git root for --changed (default: .)
  --dump                    Print the API request bodies and exit
  --help, -h                Show this help
  --version, -v             Show the version

cases options:
  --cases <file>            Cases file (default: <checklist>/cases.json)
  --filter <text>           Only cases whose id or technique contains text
  --send                    Call the API (without it, static rules only)
  --format <text|json>      Report format (default: text)
  other scan options apply: --provider --model --checklist --api-key --url
  --max-requests --concurrency --no-redact

rules options:
  --checklist <dir>         Checklist folder (default: ../security-checklist)

Notes:
  Gemini: use a paid-tier key; Google may use free-tier input to improve its products.
`

const providerFrom = (p: Parsed): Provider => {
	const id = lastValue(p, 'provider') ?? 'jev'
	if (!isProviderId(id)) throw new UsageError(`unknown provider: ${id}`)
	return PROVIDERS[id]
}

const checklistDirFrom = (p: Parsed): string =>
	lastValue(p, 'checklist') ?? DEFAULT_CHECKLIST_DIR

const scanOptionsFrom = (
	p: Parsed,
	checklist: Checklist,
	provider: Provider,
	send: boolean,
): ScanOptions => {
	const model = lastValue(p, 'model')
	const apiKey = lastValue(p, 'api-key') ?? process.env[provider.keyEnv]
	const url = lastValue(p, 'url') ?? process.env[provider.urlEnv]
	const maxRequests = positiveInt(p, 'max-requests')
	const concurrency = positiveInt(p, 'concurrency')
	if (send && !apiKey)
		throw new UsageError(
			`${provider.keyEnv} is not set. Set it, pass --api-key, or use --no-send.`,
		)
	const skip = new Set(
		(p.values.get('skip-rule') ?? [])
			.flatMap((v) => v.split(','))
			.map((v) => v.trim())
			.filter(Boolean),
	)
	for (const id of skip)
		if (!(id in checklist.rules)) throw new UsageError(`unknown rule: ${id}`)
	return {
		checklist,
		provider,
		send,
		redact: !p.bools.has('no-redact'),
		...(model !== undefined && { model }),
		...(apiKey !== undefined && { apiKey }),
		...(url !== undefined && { url }),
		...(maxRequests !== undefined && { maxRequests }),
		...(concurrency !== undefined && { concurrency }),
		...(skip.size > 0 && { skipRules: skip }),
	}
}

const writeText = async (text: string, output: string | undefined) => {
	const body = text.endsWith('\n') ? text : `${text}\n`
	if (output) {
		await Bun.write(output, body)
		console.error(`Wrote ${output}`)
	} else process.stdout.write(body)
}

const gitLines = async (root: string, args: string[]): Promise<string[]> => {
	const proc = Bun.spawn(['git', ...args], {
		cwd: root,
		stdout: 'pipe',
		stderr: 'pipe',
	})
	const [out, err, code] = await Promise.all([
		new Response(proc.stdout).text(),
		new Response(proc.stderr).text(),
		proc.exited,
	])
	if (code !== 0)
		throw new UsageError(
			`git ${args.join(' ')} failed: ${err.trim() || `exit ${code}`}`,
		)
	return out
		.split('\n')
		.map((s) => s.trim())
		.filter(Boolean)
}

const changedSkills = async (root: string, base: string): Promise<string[]> => {
	const [diff, untracked] = await Promise.all([
		gitLines(root, ['diff', '--name-only', base, '--']),
		gitLines(root, ['ls-files', '--others', '--exclude-standard']),
	])
	return skillsForChangedFiles([...new Set([...diff, ...untracked])], root)
}

const runScan = async (p: Parsed): Promise<number> => {
	const checklist = await loadChecklist(checklistDirFrom(p))
	const provider = providerFrom(p)
	const failOn = lastValue(p, 'fail-on') ?? 'block'
	if (!['block', 'review', 'never'].includes(failOn))
		throw new UsageError('--fail-on must be block, review or never')
	const format = lastValue(p, 'format') ?? 'text'
	if (!['text', 'json', 'sarif'].includes(format))
		throw new UsageError('--format must be text, json or sarif')
	const dump = p.bools.has('dump')
	const send = !p.bools.has('no-send') && !dump

	let dirs: string[]
	if (p.bools.has('changed'))
		dirs = await changedSkills(
			resolve(lastValue(p, 'root') ?? '.'),
			lastValue(p, 'base') ?? 'HEAD',
		)
	else if (p.positionals.length) dirs = await findSkills(p.positionals)
	else throw new UsageError('give a skill path, or use --changed')

	if (!dirs.length) {
		console.error('No skills found.')
		return 0
	}
	const opts = scanOptionsFrom(p, checklist, provider, send)

	const results: SkillResult[] = []
	for (const dir of dirs) {
		const bundle = await bundleFromDir(dir)
		results.push(await scanSkill(bundle, opts))
	}

	if (dump) {
		const out = results.map((r) => ({
			skill: r.skill,
			name: r.name,
			requests: r.requests.map((req) => provider.toWire(req)),
		}))
		await writeText(JSON.stringify(out, null, '\t'), lastValue(p, 'output'))
		return 0
	}

	const checklistForReport = opts.checklist
	const text =
		format === 'json'
			? `${JSON.stringify(toJsonReport(results), null, '\t')}\n`
			: format === 'sarif'
				? `${JSON.stringify(toSarif(results, checklistForReport), null, '\t')}\n`
				: formatText(results)
	await writeText(text, lastValue(p, 'output'))

	const errorCount = results.filter((r) => r.status === 'error').length
	if (errorCount) {
		console.error(
			`${errorCount} skill(s) could not be scanned (status: error).`,
		)
		return 2
	}
	const threshold = failOn === 'block' ? 2 : failOn === 'review' ? 1 : Infinity
	return results.some((r) => STATUS_RANK[r.status] >= threshold) ? 1 : 0
}

interface Case {
	id: string
	technique: string
	title: string
	rules: string[]
	expect: { malicious: string; safe: string }
	malicious: Record<string, FileInput>
	safe: Record<string, FileInput>
}

const runCases = async (p: Parsed): Promise<number> => {
	const checklistDir = checklistDirFrom(p)
	const checklist = await loadChecklist(checklistDir)
	const provider = providerFrom(p)
	const casesPath = lastValue(p, 'cases') ?? join(checklistDir, 'cases.json')
	const all = (await Bun.file(casesPath).json()) as Case[]
	if (!Array.isArray(all)) throw new UsageError(`${casesPath} is not an array`)
	const filter = lastValue(p, 'filter')
	const cases = filter
		? all.filter((c) => c.id.includes(filter) || c.technique.includes(filter))
		: all
	if (!cases.length) {
		console.error('No cases matched.')
		return 1
	}
	const send = p.bools.has('send')
	const opts = scanOptionsFrom(p, checklist, provider, send)
	const allRuleIds = Object.keys(checklist.rules)
	const tasks = cases.flatMap((c) =>
		(['malicious', 'safe'] as const).map((side) => ({
			c,
			side,
			files: c[side],
			expected: c.expect[side],
		})),
	)

	// Only the listed rules apply to a case, so static facts from other rules
	// do not change its expected status.
	const rows: {
		case: string
		technique: string
		side: 'malicious' | 'safe'
		expected: string
		actual: string
		ok: boolean
		findings: string[]
		error?: string
	}[] = []
	for (const task of tasks) {
		const bundle = bundleFromFiles(task.c.id, task.files)
		const skipRules = allRuleIds.filter((id) => !task.c.rules.includes(id))
		const result = await scanSkill(bundle, {
			...opts,
			skipRules,
		})
		rows.push({
			case: task.c.id,
			technique: task.c.technique,
			side: task.side,
			expected: task.expected,
			actual: result.status,
			ok: result.status === task.expected,
			findings: result.findings.map((f) => f.id),
			...(result.error !== undefined && { error: result.error }),
		})
	}
	const failed = rows.filter((r) => !r.ok)
	if (lastValue(p, 'format') === 'json') {
		await writeText(
			JSON.stringify(
				{ passed: rows.length - failed.length, failed: failed.length, rows },
				null,
				'\t',
			),
			lastValue(p, 'output'),
		)
	} else {
		const lines = rows.map(
			(r) =>
				`${r.ok ? 'PASS' : 'FAIL'} ${r.case} ${r.side}: got ${r.actual}, expected ${r.expected}${r.findings.length ? ` [${r.findings.join(', ')}]` : ''}${r.error ? ` (${r.error})` : ''}`,
		)
		lines.push(
			`${rows.length - failed.length} passed, ${failed.length} failed (${rows.length} checks, ${send ? 'with model' : 'static only'}).`,
		)
		await writeText(lines.join('\n'), lastValue(p, 'output'))
	}
	return failed.length ? 1 : 0
}

const runRules = async (p: Parsed): Promise<number> => {
	const checklist = await loadChecklist(checklistDirFrom(p))
	const lines: string[] = []
	for (const [id, r] of Object.entries(checklist.rules)) {
		const operands = [
			...r.yes.map((k) => `${k} >= ${checklist.thresholds.yes}`),
			...r.no.map((k) => `${k} <= ${checklist.thresholds.no}`),
		]
		lines.push(
			`${r.gate.padEnd(6)} ${id}: ${r.title} (${operands.join(' AND ')})`,
		)
	}
	await writeText(lines.join('\n'), lastValue(p, 'output'))
	return 0
}

export const runCli = async (argv: string[]): Promise<number> => {
	try {
		const p = parse(argv)
		if (p.bools.has('version')) {
			process.stdout.write(`${VERSION}\n`)
			return 0
		}
		if (p.command === 'help' || p.bools.has('help')) {
			process.stdout.write(HELP)
			return 0
		}
		if (p.command === 'cases') return await runCases(p)
		if (p.command === 'rules') return await runRules(p)
		return await runScan(p)
	} catch (err) {
		if (err instanceof UsageError) {
			console.error(`error: ${err.message}`)
			return 2
		}
		console.error(`error: ${(err as Error).message}`)
		return 2
	}
}
