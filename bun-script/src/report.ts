/**
 * Output formats for scan results: JSON for backends and CI, SARIF for code
 * scanning tools, and plain text for people and terminal logs.
 */
import { relative } from 'node:path'
import type { Checklist } from './checklist'
import type { RuleResult, SkillResult, Status } from './scan'

/** Results without the built requests, which are large and only for --dump. */
export const toJsonReport = (results: SkillResult[]) =>
	results.map((r) => {
		const { requests: _requests, ...rest } = r
		return rest
	})

const valuesText = (values: Record<string, number | null>): string =>
	Object.entries(values)
		.map(([k, v]) => `${k}=${v === null ? '?' : v.toFixed(2)}`)
		.join(', ')

export const formatText = (results: SkillResult[]): string => {
	const lines: string[] = []
	for (const r of results) {
		lines.push(`${r.status.toUpperCase()} ${r.name || r.skill} (${r.skill})`)
		lines.push(
			`  provider: ${r.provider}${r.sent ? '' : ' (static only)'}, model: ${r.model}`,
		)
		if (r.error) lines.push(`  error: ${r.error}`)
		for (const f of r.findings)
			lines.push(
				`  [${f.gate}] ${f.id}: ${f.title}${Object.keys(f.values).length ? ` (${valuesText(f.values)})` : ''}`,
			)
		for (const u of r.unsure)
			lines.push(
				`  [unsure, ${u.gate}] ${u.id}: ${u.title} (${valuesText(u.values)})`,
			)
		for (const p of r.problems) lines.push(`  problem: ${p}`)
		for (const n of r.notes) lines.push(`  note: ${n}`)
		lines.push(
			`  redactions: ${r.redactions}, estimated tokens: ${r.estimatedTokens}, usage: ${r.usage.input_tokens} in / ${r.usage.output_tokens} out`,
		)
	}
	const count = (status: Status) =>
		results.filter((r) => r.status === status).length
	lines.push(
		`Summary: ${results.length} skill(s) — ${count('pass')} pass, ${count('review')} review, ${count('block')} block, ${count('error')} error.`,
	)
	return `${lines.join('\n')}\n`
}

const SARIF_SCHEMA =
	'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json'

const sarifLevel = (r: RuleResult): 'error' | 'warning' | 'note' =>
	r.verdict === 'finding' ? (r.gate === 'block' ? 'error' : 'warning') : 'note'

const location = (skill: string, hasSkillFile = false) => {
	const base = relative(process.cwd(), skill).replaceAll('\\', '/') || '.'
	const uri = hasSkillFile
		? base === '.'
			? 'SKILL.md'
			: `${base}/SKILL.md`
		: base
	return {
		physicalLocation: {
			artifactLocation: { uri },
		},
	}
}

/** SARIF 2.1.0 log with one result per finding, unsure rule and scanner error. */
export const toSarif = (results: SkillResult[], checklist: Checklist) => {
	const rules = new Map<string, Record<string, unknown>>()
	const addRule = (id: string, rule: Record<string, unknown>) => {
		if (!rules.has(id)) rules.set(id, { id, ...rule })
	}
	for (const [id, r] of Object.entries(checklist.rules)) {
		if (
			!results.some(
				(s) =>
					s.findings.some((rr) => rr.id === id) ||
					s.unsure.some((rr) => rr.id === id),
			)
		)
			continue
		addRule(id, {
			name: id,
			shortDescription: { text: r.title },
			fullDescription: {
				text: `Gate: ${r.gate}.${r.pinchbeck?.length ? ` Pinchbeck techniques: ${r.pinchbeck.join(', ')}.` : ''}`,
			},
			defaultConfiguration: {
				level: r.gate === 'block' ? 'error' : 'warning',
			},
			properties: { gate: r.gate, pinchbeck: r.pinchbeck ?? [] },
		})
	}
	const out: Record<string, unknown>[] = []
	for (const r of results) {
		const hasSkillFile = !r.problems.some((p) => p.startsWith('no SKILL.md'))
		for (const rule of [...r.findings, ...r.unsure])
			out.push({
				ruleId: rule.id,
				level: sarifLevel(rule),
				message: {
					text: `${rule.title}${Object.keys(rule.values).length ? ` (${valuesText(rule.values)})` : ''}`,
				},
				locations: [location(r.skill, hasSkillFile)],
				properties: {
					skill: r.name || r.skill,
					gate: rule.gate,
					verdict: rule.verdict,
					values: rule.values,
				},
			})
		if (r.error) {
			addRule('scanner_error', {
				name: 'scanner_error',
				shortDescription: { text: 'The scanner could not finish this skill' },
				defaultConfiguration: { level: 'error' },
			})
			out.push({
				ruleId: 'scanner_error',
				level: 'error',
				message: { text: r.error },
				locations: [location(r.skill, hasSkillFile)],
				properties: { skill: r.name || r.skill },
			})
		}
	}
	return {
		$schema: SARIF_SCHEMA,
		version: '2.1.0',
		runs: [
			{
				tool: {
					driver: {
						name: 'skill-md-security-scanner',
						informationUri: 'https://github.com/NMitchem/pinchbeck',
						rules: [...rules.values()],
					},
				},
				results: out,
			},
		],
	}
}
