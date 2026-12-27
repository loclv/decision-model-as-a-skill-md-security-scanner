/**
 * The scan engine: analyze a skill bundle, ask the decision model the
 * checklist questions, and apply the rules. No CLI or file output here, so a
 * backend can import `scanSkill` directly.
 */
import { type Analysis, analyze, type Doc } from './analyze'
import type { SkillBundle } from './bundle'
import {
	type Checklist,
	evaluateRule,
	type Gate,
	noOperands,
	questionsToSend,
	usedQuestions,
	type Verdict,
} from './checklist'
import {
	type CallFn,
	type CallOptions,
	type DecisionRequest,
	mapLimit,
	type NoulQuestion,
	type Provider,
} from './providers'

export type Status = 'pass' | 'review' | 'block' | 'error'
export const STATUS_RANK: Record<Status, number> = {
	pass: 0,
	review: 1,
	block: 2,
	error: 3,
}

export interface RuleResult {
	id: string
	gate: Gate
	title: string
	verdict: Verdict
	/** Value of each operand; null if the question was not answered. */
	values: Record<string, number | null>
}

export interface SkillResult {
	skill: string
	name: string
	description: string
	status: Status
	/** True if the decision model was called. */
	sent: boolean
	provider: Provider['id']
	model: string
	findings: RuleResult[]
	unsure: RuleResult[]
	rules: RuleResult[]
	facts: Record<string, number>
	answers: Record<string, number>
	notes: string[]
	problems: string[]
	redactions: number
	estimatedTokens: number
	usage: { input_tokens: number; output_tokens: number }
	/** The requests, as built. Omitted from JSON reports. */
	requests: DecisionRequest[]
	error?: string
}

export interface ScanOptions {
	checklist: Checklist
	provider: Provider
	model?: string
	/** Call the decision model. Without it only static rules are applied. */
	send?: boolean
	apiKey?: string
	url?: string
	/** Replace the API call, e.g. in tests. */
	call?: CallFn
	callOptions?: Omit<CallOptions, 'apiKey' | 'url'>
	/** Requests at the same time for one skill. */
	concurrency?: number
	/** Requests per skill; a larger skill is judged in part and marked too_large. */
	maxRequests?: number
	skipRules?: Iterable<string>
	redact?: boolean
}

/** Rough token count: about 3 UTF-8 bytes per token for code and prose. */
export const estimateTokens = (value: unknown): number =>
	Math.ceil(
		Buffer.byteLength(
			typeof value === 'string' ? value : JSON.stringify(value),
			'utf8',
		) / 3,
	)

/** Room left for the state in one request, with a margin for JSON and wrappers. */
export const stateBudget = (
	provider: Provider,
	questions: Record<string, NoulQuestion>,
): number => {
	const sizes = Object.values(questions).map(estimateTokens)
	const longest = Math.max(0, ...sizes)
	const total = sizes.reduce((a, b) => a + b, 0)
	return (
		Math.min(
			provider.limits.perQuestion - longest,
			provider.limits.perRequest - total,
		) - 1000
	)
}

interface Item {
	part: 'files' | 'revealed'
	label: string
	text: string
}

const render = (items: Item[]) =>
	items.map((i) => `===== ${i.label} =====\n${i.text}\n`).join('\n')

/** Cut text to about `tokens` tokens on a UTF-8 character boundary, saying how much was cut. */
const cap = (text: string, tokens: number): string => {
	const max = tokens * 3
	const buf = Buffer.from(text, 'utf8')
	if (buf.byteLength <= max) return text
	let end = max
	// Walk back past UTF-8 continuation bytes so we don't split a multi-byte character.
	while (end > 0 && ((buf[end] ?? 0) & 0xc0) === 0x80) end--
	const cut = buf.subarray(0, end).toString('utf8')
	return `${cut}\n[scanner: cut here; the rest is in the files part]`
}

/** Split an item into windows of whole lines that each fit in `tokens`. */
const splitItem = (item: Item, tokens: number): Item[] => {
	const max = Math.max(300, tokens * 3)
	const windows: string[] = []
	let cur = ''
	for (const raw of item.text.split('\n')) {
		const pieces: string[] = []
		for (let i = 0; i < raw.length || i === 0; i += max)
			pieces.push(raw.slice(i, i + max))
		for (const line of pieces) {
			if (cur && Buffer.byteLength(cur) + Buffer.byteLength(line) + 1 > max) {
				windows.push(cur)
				cur = ''
			}
			cur = cur ? `${cur}\n${line}` : line
		}
	}
	if (cur || !windows.length) windows.push(cur)
	return windows.map((text, k) => ({
		...item,
		label:
			windows.length > 1
				? `${item.label} [${k + 1}/${windows.length}]`
				: item.label,
		text,
	}))
}

/**
 * Build the requests for one skill. Small skills need one request. Larger
 * ones are split by file (and long files by lines); every request repeats
 * the name, description, frontmatter and file list, so each part can be
 * judged against the stated purpose.
 */
export const buildRequests = (
	a: Analysis,
	{
		provider,
		model,
		questions,
		maxRequests = 12,
	}: {
		provider: Provider
		model: string
		questions: Record<string, NoulQuestion>
		maxRequests?: number
	},
): { requests: DecisionRequest[]; truncated: boolean } => {
	if (!Object.keys(questions).length) return { requests: [], truncated: false }
	const budget = stateBudget(provider, questions)
	if (budget < 4000)
		throw new Error(
			`questions leave too little room for the skill (${budget} tokens)`,
		)
	const inventory = cap(
		a.inventory.map((l) => `- ${l}`).join('\n'),
		Math.floor(budget / 10),
	)
	const skill = `name: ${a.name || '(missing)'}\ndescription: ${a.description || '(missing)'}\nfiles:\n${inventory}`
	const base = {
		skill,
		frontmatter: cap(a.frontmatter || '(none)', Math.floor(budget / 5)),
		scanner_notes: cap(a.notes.join('\n') || '(none)', Math.floor(budget / 10)),
	}
	const avail = budget - estimateTokens(base) - 100
	const items: Item[] = [
		...a.docs.map((d: Doc) => ({
			part: 'files' as const,
			label: d.path,
			text: d.text,
		})),
		...a.revealed.map((d: Doc) => ({
			part: 'revealed' as const,
			label: d.path,
			text: d.text,
		})),
	].flatMap((i) =>
		estimateTokens(render([i])) > avail ? splitItem(i, avail - 50) : [i],
	)

	const chunks: Item[][] = [[]]
	let used = 0
	for (const item of items) {
		const size = estimateTokens(render([item]))
		if (used + size > avail && (chunks.at(-1) as Item[]).length) {
			chunks.push([])
			used = 0
		}
		;(chunks.at(-1) as Item[]).push(item)
		used += size
	}
	const truncated = chunks.length > maxRequests
	const kept = chunks.slice(0, maxRequests)
	const requests = kept.map((chunk, k) => ({
		model,
		state: {
			...base,
			skill:
				kept.length > 1 || truncated
					? `${skill}\n\nThis request shows part ${k + 1} of ${chunks.length} of the skill's files; the other parts are judged separately.`
					: skill,
			files: render(chunk.filter((i) => i.part === 'files')) || '(none)',
			revealed: render(chunk.filter((i) => i.part === 'revealed')) || '(none)',
		},
		questions,
	}))
	return { requests, truncated }
}

/**
 * Combine answers from several requests: the riskier value wins, which is the
 * highest for `yes` operands and the lowest for `no` operands.
 */
export const combineAnswers = (
	responses: Record<string, { noul?: number }>[],
	lowWins: Set<string>,
): Record<string, number> => {
	const out: Record<string, number> = {}
	for (const answers of responses)
		for (const [id, a] of Object.entries(answers)) {
			if (typeof a.noul !== 'number' || !Number.isFinite(a.noul)) continue
			const prev = out[id]
			out[id] =
				prev === undefined
					? a.noul
					: lowWins.has(id)
						? Math.min(prev, a.noul)
						: Math.max(prev, a.noul)
		}
	return out
}

/** Scan one skill bundle. Never throws for API errors; they set `status: 'error'`. */
export const scanSkill = async (
	bundle: SkillBundle,
	opts: ScanOptions,
): Promise<SkillResult> => {
	const { checklist, provider } = opts
	const model = opts.model ?? provider.defaultModel
	const skip = new Set(opts.skipRules ?? [])
	const a = analyze(bundle, { redactSecrets: opts.redact ?? true })
	const questions = questionsToSend(checklist, usedQuestions(checklist, skip))
	const { requests, truncated } = buildRequests(a, {
		provider,
		model,
		questions,
		...(opts.maxRequests !== undefined && { maxRequests: opts.maxRequests }),
	})
	const facts = { ...a.facts }
	if (truncated) {
		facts['too_large'] = 1
		a.notes.push(
			`Only the first ${requests.length} requests were sent; the rest of the skill was not judged.`,
		)
	}

	let answers: Record<string, number> = {}
	const usage = { input_tokens: 0, output_tokens: 0 }
	let error: string | undefined
	const sent = Boolean(opts.send) && requests.length > 0
	if (sent) {
		const call = opts.call ?? provider.call
		if (!opts.call && !opts.apiKey) error = `${provider.keyEnv} is not set`
		else
			try {
				const responses = await mapLimit(
					requests,
					opts.concurrency ?? 3,
					(req) =>
						call(req, {
							...opts.callOptions,
							apiKey: opts.apiKey ?? '',
							...(opts.url !== undefined && { url: opts.url }),
						}),
				)
				for (const r of responses) {
					usage.input_tokens += r.usage?.input_tokens ?? 0
					usage.output_tokens += r.usage?.output_tokens ?? 0
				}
				answers = combineAnswers(
					responses.map((r) => r.answers),
					noOperands(checklist),
				)
				const missing = Object.keys(questions).filter(
					(q) => answers[q] === undefined,
				)
				if (missing.length)
					a.notes.push(`No answer for: ${missing.join(', ')}.`)
			} catch (err) {
				error = (err as Error).message
			}
	}

	const values: Record<string, number | undefined> = { ...answers, ...facts }
	const rules: RuleResult[] = Object.entries(checklist.rules)
		.filter(([id]) => !skip.has(id))
		.map(([id, r]) => ({
			id,
			gate: r.gate,
			title: r.title,
			verdict: evaluateRule(r, values, checklist.thresholds),
			values: Object.fromEntries(
				[...r.yes, ...r.no].map((k) => [k, values[k] ?? null]),
			),
		}))
	const findings = rules.filter((r) => r.verdict === 'finding')
	// Without answers every model rule is unsure; that is not a result.
	const unsure =
		sent && !error ? rules.filter((r) => r.verdict === 'unsure') : []
	const status: Status = error
		? 'error'
		: findings.some((r) => r.gate === 'block')
			? 'block'
			: findings.length ||
					a.problems.length ||
					unsure.some((r) => r.gate === 'block')
				? 'review'
				: 'pass'
	return {
		skill: bundle.root,
		name: a.name,
		description: a.description,
		status,
		sent,
		provider: provider.id,
		model,
		findings,
		unsure,
		rules,
		facts,
		answers,
		notes: a.notes,
		problems: a.problems,
		redactions: a.redactions,
		estimatedTokens: requests.reduce(
			(n, r) => n + estimateTokens(provider.toWire(r)),
			0,
		),
		usage,
		requests,
		...(error !== undefined && { error }),
	}
}
