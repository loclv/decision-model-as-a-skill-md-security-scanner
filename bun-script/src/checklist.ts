/**
 * The security checklist: questions for the decision model, static facts the
 * scanner measures itself, and the rules that combine them. The data lives in
 * security-checklist/questions.json so it can be reviewed without the code.
 */
import { join, resolve } from 'node:path'
import type { NoulQuestion } from './providers'

export type Gate = 'block' | 'review'
export type Verdict = 'finding' | 'clear' | 'unsure'

export interface Rule {
	gate: Gate
	title: string
	/** Operands that must be high (>= thresholds.yes) for a finding. */
	yes: string[]
	/** Operands that must be low (<= thresholds.no) for a finding. */
	no: string[]
	/** Matching pinchbeck techniques, for reference only. */
	pinchbeck?: string[]
}

export interface Checklist {
	version: number
	thresholds: { yes: number; no: number }
	/** Prepended to every question: the decision APIs judge each question alone. */
	preamble: string
	static_facts: Record<string, string>
	questions: Record<string, NoulQuestion>
	rules: Record<string, Rule>
}

export const DEFAULT_CHECKLIST_DIR = resolve(
	import.meta.dir,
	'../../security-checklist',
)

const fail = (msg: string): never => {
	throw new Error(`invalid checklist: ${msg}`)
}

/** Check the shape and that every rule operand is a question or a static fact. */
export const validateChecklist = (data: unknown): Checklist => {
	const c = data as Checklist
	if (!c || typeof c !== 'object') fail('not an object')
	if (typeof c.version !== 'number') fail('version must be a number')
	const { yes, no } = c.thresholds ?? {}
	if (
		typeof yes !== 'number' ||
		typeof no !== 'number' ||
		!(no >= 0 && no < yes && yes <= 1)
	)
		fail('thresholds must satisfy 0 <= no < yes <= 1')
	if (typeof c.preamble !== 'string') fail('preamble must be a string')
	for (const [id, q] of Object.entries(c.questions ?? {})) {
		if (q.type !== 'noul') fail(`question ${id}: only noul is supported`)
		if (typeof q.instructions !== 'string' || !q.instructions)
			fail(`question ${id}: instructions must be a non-empty string`)
		if (!/^[A-Za-z0-9_-]{1,64}$/.test(id))
			fail(`question ${id}: key must be 1-64 of A-Z a-z 0-9 _ -`)
		if (id in (c.static_facts ?? {}))
			fail(`${id} is both a question and a static fact`)
	}
	const operands = new Set([
		...Object.keys(c.questions ?? {}),
		...Object.keys(c.static_facts ?? {}),
	])
	for (const [id, r] of Object.entries(c.rules ?? {})) {
		if (r.gate !== 'block' && r.gate !== 'review')
			fail(`rule ${id}: gate must be block or review`)
		if (typeof r.title !== 'string' || !r.title)
			fail(`rule ${id}: title must be a non-empty string`)
		if (!Array.isArray(r.yes) || !Array.isArray(r.no))
			fail(`rule ${id}: yes and no must be arrays`)
		if (r.yes.length + r.no.length === 0) fail(`rule ${id}: has no operands`)
		for (const op of [...r.yes, ...r.no])
			if (!operands.has(op)) fail(`rule ${id}: unknown operand ${op}`)
	}
	return c
}

export const loadChecklist = async (
	dir = DEFAULT_CHECKLIST_DIR,
): Promise<Checklist> =>
	validateChecklist(await Bun.file(join(dir, 'questions.json')).json())

/**
 * Clear if any `yes` operand is low or any `no` operand is high, a finding if
 * every `yes` is high and every `no` is low, unsure otherwise. A missing value
 * (a question that was not asked) is never high or low.
 */
export const evaluateRule = (
	rule: Pick<Rule, 'yes' | 'no'>,
	values: Record<string, number | undefined>,
	t: { yes: number; no: number },
): Verdict => {
	const yes = rule.yes.map((k) => values[k])
	const no = rule.no.map((k) => values[k])
	if (
		yes.some((v) => v !== undefined && v <= t.no) ||
		no.some((v) => v !== undefined && v >= t.yes)
	)
		return 'clear'
	if (
		yes.every((v) => v !== undefined && v >= t.yes) &&
		no.every((v) => v !== undefined && v <= t.no)
	)
		return 'finding'
	return 'unsure'
}

/** The questions as sent: each one carries the preamble, since each is judged alone. */
export const questionsToSend = (
	c: Checklist,
	only?: Set<string>,
): Record<string, NoulQuestion> =>
	Object.fromEntries(
		Object.entries(c.questions)
			.filter(([id]) => !only || only.has(id))
			.map(([id, q]) => [
				id,
				{ ...q, instructions: `${c.preamble}\n\n${q.instructions}` },
			]),
	)

/** Questions that some active rule uses as a `no` operand. */
export const noOperands = (c: Checklist): Set<string> =>
	new Set(Object.values(c.rules).flatMap((r) => r.no))

/** Questions some rule still needs once `skip` rules are dropped. */
export const usedQuestions = (
	c: Checklist,
	skip: Set<string> = new Set(),
): Set<string> =>
	new Set(
		Object.entries(c.rules)
			.filter(([id]) => !skip.has(id))
			.flatMap(([, r]) => [...r.yes, ...r.no])
			.filter((op) => op in c.questions),
	)
