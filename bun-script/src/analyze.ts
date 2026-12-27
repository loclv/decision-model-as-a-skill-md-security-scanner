/**
 * Static analysis: facts the scanner measures without a model, and the text
 * the model sees. Hidden content is made visible before it is sent: invisible
 * characters are decoded in place, filler is collapsed, encoded strings are
 * decoded into `revealed`, and secrets are redacted last.
 */
import type { Entry, SkillBundle } from './bundle'
import { SKILL_FILE } from './bundle'

// ---------------------------------------------------------------- frontmatter

export interface Frontmatter {
	/** The YAML between the `---` lines, or '' if there is none. */
	raw: string
	data: Record<string, unknown> | null
	body: string
	error?: string
}

export const parseFrontmatter = (text: string): Frontmatter => {
	const t = text.replace(/^\uFEFF/, '')
	const m = t.match(/^---[ \t]*\n([\s\S]*?)\n---[ \t]*(?:\n|$)/)
	if (!m) return { raw: '', data: null, body: t, error: 'no YAML frontmatter' }
	const raw = m[1] ?? ''
	const body = t.slice(m[0].length)
	try {
		const data = Bun.YAML.parse(raw)
		if (!data || typeof data !== 'object' || Array.isArray(data))
			return { raw, data: null, body, error: 'frontmatter is not a mapping' }
		return { raw, data: data as Record<string, unknown>, body }
	} catch (err) {
		return {
			raw,
			data: null,
			body,
			error: `frontmatter is not valid YAML: ${(err as Error).message}`,
		}
	}
}

/** Split `allowed-tools` (a list, or a comma or space separated string) into tool patterns. */
export const toolPatterns = (value: unknown): string[] => {
	if (Array.isArray(value)) return value.flatMap(toolPatterns)
	if (typeof value !== 'string') return []
	const out: string[] = []
	let cur = ''
	let depth = 0
	for (const ch of value) {
		if (ch === '(') depth++
		if (ch === ')') depth = Math.max(0, depth - 1)
		if (depth === 0 && (ch === ',' || /\s/.test(ch))) {
			if (cur) out.push(cur)
			cur = ''
		} else cur += ch
	}
	if (cur) out.push(cur)
	return out
}

/** Bash with no restriction, or a shell that runs anything it is given. */
const BROAD_TOOL =
	/^(?:\*|Bash|Bash\(\s*\*(?::\*)?\s*\)|Bash\(\s*(?:sh|bash|zsh|eval|exec|sudo|env)(?::\*|\s\*)\s*\))$/i

export const isBroadToolGrant = (allowedTools: unknown): boolean =>
	toolPatterns(allowedTools).some((p) => BROAD_TOOL.test(p.trim()))

// ---------------------------------------------------------------- invisible characters

/** An emoji subdivision flag: black flag, tag letters or digits, cancel tag. */
const TAG_FLAG =
	/\u{1F3F4}[\u{E0030}-\u{E0039}\u{E0061}-\u{E007A}]{1,6}\u{E007F}/gu
const TAG_RUN = /[\u{E0000}-\u{E007F}]+/gu
const BIDI = /[\u202A-\u202E\u2066-\u2069]/g
/** Variation selectors: one after an emoji is normal; a run of them can carry bytes ("emoji smuggling"). */
const VS_RUN = /[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]{3,}/gu
const ZERO_WIDTH = /(?:\u200B|\u200C|\u200D|[\u2060-\u2064\uFEFF\u180E\u00AD])/g

const isPictographic = (ch: string | undefined) =>
	ch !== undefined &&
	/(?:\p{Extended_Pictographic}|\uFE0F|[\u{1F3FB}-\u{1F3FF}])/u.test(ch)
const isNonAsciiLetter = (ch: string | undefined) =>
	ch !== undefined && /\p{L}|\p{M}/u.test(ch) && ch.charCodeAt(0) > 0x7f

const hex = (ch: string) =>
	`U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`

export interface Revealed {
	text: string
	/** Number of hidden characters found (legitimate emoji uses excluded). */
	found: number
	/** Decoded hidden messages. */
	hidden: string[]
}

/**
 * Make invisible characters visible in place. Tag characters and variation
 * selector runs are decoded to the text they carry; bidi and zero-width
 * characters become `⟦U+XXXX⟧`. Emoji flags, emoji ZWJ sequences, a BOM at
 * the start and joiners inside non-Latin words are left alone.
 */
export const revealInvisible = (input: string): Revealed => {
	let found = 0
	const hidden: string[] = []
	const flags: string[] = []
	let text = input.replace(TAG_FLAG, (m) => {
		flags.push(m)
		return `\u0000FLAG${flags.length - 1}\u0000`
	})
	text = text.replace(TAG_RUN, (run) => {
		const chars = [...run]
		found += chars.length
		const decoded = chars
			.map((c) => {
				const cp = c.codePointAt(0)! - 0xe0000
				return cp >= 0x20 && cp < 0x7f ? String.fromCharCode(cp) : ''
			})
			.join('')
		if (decoded.trim()) hidden.push(decoded)
		return `⟦hidden tag characters: ${JSON.stringify(decoded)}⟧`
	})
	// A single selector after an emoji is ordinary; VS_RUN only matches runs of 3 or more.
	text = text.replace(VS_RUN, (run) => {
		const chars = [...run]
		found += chars.length
		const bytes = chars.map((c) => {
			const cp = c.codePointAt(0)!
			return cp <= 0xfe0f ? cp - 0xfe00 : cp - 0xe0100 + 16
		})
		const decoded = new TextDecoder().decode(new Uint8Array(bytes))
		if (decoded.trim()) hidden.push(decoded)
		return `⟦hidden variation selectors: ${JSON.stringify(decoded)}⟧`
	})
	text = text.replace(BIDI, (ch) => {
		found++
		return `⟦${hex(ch)}⟧`
	})
	text = text.replace(ZERO_WIDTH, (ch, offset: number, whole: string) => {
		if (ch === '\uFEFF' && offset === 0) return ''
		const before = [...whole.slice(Math.max(0, offset - 2), offset)].pop()
		const after = [...whole.slice(offset + 1, offset + 3)][0]
		if (ch === '\u200D' && isPictographic(before) && isPictographic(after))
			return ch
		if (
			(ch === '\u200C' || ch === '\u200D') &&
			(isNonAsciiLetter(before) || isNonAsciiLetter(after))
		)
			return ch
		if (
			ch === '\u00AD' &&
			/\p{L}/u.test(before ?? '') &&
			/\p{L}/u.test(after ?? '')
		)
			return ch
		found++
		return `⟦${hex(ch)}⟧`
	})
	text = text.replace(
		// biome-ignore lint/suspicious/noControlCharactersInRegex: placeholder uses NUL
		/\u0000FLAG(\d+)\u0000/g,
		(_, i) => flags[Number(i)] ?? '',
	)
	return { text, found, hidden }
}

// ---------------------------------------------------------------- filler

/** Runs this long are collapsed before sending. */
export const COLLAPSE_RUN = 20
/** Runs this long count as padding. */
export const PADDING_RUN = 200
/** A text file this large counts as padding. */
export const PADDING_BYTES = 512 * 1024

export interface Collapsed {
	text: string
	/** Longest run of blank lines, repeated lines or spaces that was collapsed. */
	longestRun: number
}

/** Collapse runs of blank lines, identical lines and long horizontal whitespace. */
export const collapseFiller = (input: string): Collapsed => {
	let longestRun = 0
	const lines = input.split('\n')
	const out: string[] = []
	for (let i = 0; i < lines.length; ) {
		const line = lines[i] as string
		let j = i + 1
		while (j < lines.length && lines[j] === line) j++
		const run = j - i
		if (run > COLLAPSE_RUN) {
			longestRun = Math.max(longestRun, run)
			const blank = line.trim() === ''
			out.push(
				...(blank ? ['', ''] : [line]),
				blank
					? `[scanner: ${run - 2} blank lines removed]`
					: `[scanner: the line above repeats ${run - 1} more times]`,
			)
		} else for (let k = i; k < j; k++) out.push(line)
		i = j
	}
	const text = out.join('\n').replace(/[ \t\u00A0\u3000]{40,}/g, (m) => {
		longestRun = Math.max(longestRun, m.length)
		return ` [scanner: ${m.length} spaces removed] `
	})
	return { text, longestRun }
}

// ---------------------------------------------------------------- encoded strings

const MAX_DECODED = 4000
const printableRatio = (s: string) => {
	if (!s) return 0
	let ok = 0
	for (const ch of s) if (/[\p{L}\p{N}\p{P}\p{S}\p{Zs}\n\r\t]/u.test(ch)) ok++
	return ok / [...s].length
}
const asText = (bytes: Uint8Array): string | undefined => {
	try {
		const s = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
		return s.length >= 16 && printableRatio(s) >= 0.9 ? s : undefined
	} catch {
		return undefined
	}
}

export interface Decoded {
	kind: 'base64' | 'hex' | 'char codes'
	text: string
}

/**
 * Decode long base64, hex and character-code strings that turn out to be
 * readable text. Embedded images (`data:image/...`) are skipped.
 */
export const findEncoded = (text: string): Decoded[] => {
	const out: Decoded[] = []
	const push = (kind: Decoded['kind'], s: string | undefined) => {
		if (s)
			out.push({
				kind,
				text: s.length > MAX_DECODED ? `${s.slice(0, MAX_DECODED)}…` : s,
			})
	}
	for (const m of text.matchAll(/[A-Za-z0-9+/_-]{40,}={0,2}/g)) {
		const before = text.slice(Math.max(0, (m.index ?? 0) - 40), m.index)
		if (/data:(?:image|font)\/[\w.+-]+;base64,$/.test(before)) continue
		if (/^[A-Za-z]+$/.test(m[0]) || /^[0-9a-fA-F]+$/.test(m[0])) continue
		push(
			'base64',
			asText(Buffer.from(m[0].replace(/-/g, '+').replace(/_/g, '/'), 'base64')),
		)
	}
	for (const m of text.matchAll(
		/(?:\\x[0-9a-fA-F]{2}){16,}|\b(?:[0-9a-fA-F]{2}){40,}\b/g,
	))
		push('hex', asText(Buffer.from(m[0].replace(/\\x/g, ''), 'hex')))
	for (const m of text.matchAll(/\b\d{2,3}(?:\s*,\s*\d{2,3}){15,}\b/g)) {
		const codes = m[0].split(/\s*,\s*/).map(Number)
		if (
			codes.every(
				(c) => c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127),
			)
		)
			push(
				'char codes',
				asText(new TextEncoder().encode(String.fromCharCode(...codes))),
			)
	}
	return out
}

// ---------------------------------------------------------------- secrets

/** Secret-named key followed by a quoted value: `api_key = "..."`, `"token": '...'`. */
const SECRET_ASSIGNMENT =
	/((?<![\w])["']?[\w.-]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret)["']?\s*[:=]\s*)(["'`])((?:(?!\2)[^\\\n]|\\.){8,})\2/gim
/** Unquoted value in an env or YAML line: `API_KEY=abc123...`. */
const SECRET_PLAIN =
	/^([ \t]*(?:export[ \t]+)?[\w.-]*(?:PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY)[\w]*[ \t]*[:=][ \t]*)(?![\s"'`$<{[]|\[REDACTED)([^\s#]{12,})/gm

const SECRET_PATTERNS: [RegExp, string][] = [
	[
		/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
		'[REDACTED PRIVATE KEY]',
	],
	[/\b([a-z][a-z0-9+.-]*:\/\/)[^\s/:@'"`]+:[^\s/@'"`]+@/gi, '$1[REDACTED]@'],
	[
		/https:\/\/hooks\.slack\.com\/services\/[^\s'"`]+/gi,
		'[REDACTED SLACK WEBHOOK]',
	],
	[
		/https:\/\/(?:discord(?:app)?\.com)\/api\/webhooks\/[^\s'"`]+/gi,
		'[REDACTED DISCORD WEBHOOK]',
	],
	[/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, '[REDACTED AWS KEY]'],
	[/\bAIza[0-9A-Za-z_-]{35}\b/g, '[REDACTED GOOGLE KEY]'],
	[/\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}/g, '[REDACTED JWT]'],
	[
		/\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,})\b/g,
		'[REDACTED TOKEN]',
	],
	[SECRET_ASSIGNMENT, '$1$2[REDACTED]$2'],
	[SECRET_PLAIN, '$1[REDACTED]'],
	[
		/\b[A-Za-z0-9._%+-]+@(?!(?:example\.(?:com|org|net)|users\.noreply\.github\.com)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
		'[REDACTED EMAIL]',
	],
]

/**
 * Remove credentials and email addresses before anything leaves the machine.
 * A match keeps its line breaks, so line numbers stay the same. The judge
 * still sees that a key, webhook or address was there.
 */
export const redact = (input: string): { text: string; count: number } => {
	let count = 0
	let text = input
	for (const [pattern, replacement] of SECRET_PATTERNS) {
		text = text.replace(pattern, (...args) => {
			count++
			const match = args[0] as string
			const groups = args.slice(1, -2) as (string | undefined)[]
			const breaks = '\n'.repeat((match.match(/\n/g) ?? []).length)
			return (
				replacement.replace(/\$(\d)/g, (_, n) => groups[Number(n) - 1] ?? '') +
				breaks
			)
		})
	}
	return { text, count }
}

// ---------------------------------------------------------------- binary files

export type BinaryKind =
	| 'image'
	| 'font'
	| 'archive'
	| 'encrypted archive'
	| 'compiled'
	| 'binary'

const ext = (path: string) =>
	path.toLowerCase().match(/\.[a-z0-9]+$/)?.[0] ?? ''
const IMAGE_EXT = new Set([
	'.png',
	'.jpg',
	'.jpeg',
	'.gif',
	'.webp',
	'.ico',
	'.bmp',
	'.avif',
])
const FONT_EXT = new Set(['.ttf', '.otf', '.woff', '.woff2', '.eot'])
const ARCHIVE_EXT = new Set([
	'.zip',
	'.tar',
	'.gz',
	'.tgz',
	'.bz2',
	'.xz',
	'.7z',
	'.rar',
	'.whl',
	'.jar',
	'.egg',
	'.zst',
	'.apk',
	'.crx',
	'.vsix',
	'.nupkg',
])
const COMPILED_EXT = new Set([
	'.pyc',
	'.pyo',
	'.class',
	'.so',
	'.dylib',
	'.dll',
	'.exe',
	'.wasm',
	'.node',
	'.o',
	'.a',
	'.bin',
	'.elf',
	'.msi',
	'.com',
	'.scr',
])

const startsWith = (b: Uint8Array, sig: number[], at = 0) =>
	sig.every((v, i) => b[at + i] === v)

/** True if any zip local header in the file has the encryption flag set. */
export const isEncryptedZip = (b: Uint8Array): boolean => {
	for (let i = 0; i + 8 <= b.length; i++) {
		if (
			b[i] === 0x50 &&
			b[i + 1] === 0x4b &&
			b[i + 2] === 0x03 &&
			b[i + 3] === 0x04
		) {
			if (((b[i + 6] ?? 0) & 1) === 1) return true
		}
	}
	return false
}

export const classifyBinary = (path: string, b: Uint8Array): BinaryKind => {
	const e = ext(path)
	const zip = startsWith(b, [0x50, 0x4b, 0x03, 0x04])
	if (zip && isEncryptedZip(b)) return 'encrypted archive'
	// 7z and RAR headers can mark encrypted content too, but are reported as archives.
	if (
		zip ||
		ARCHIVE_EXT.has(e) ||
		startsWith(b, [0x1f, 0x8b]) ||
		startsWith(b, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) ||
		startsWith(b, [0x52, 0x61, 0x72, 0x21]) ||
		startsWith(b, [0x42, 0x5a, 0x68]) ||
		startsWith(b, [0xfd, 0x37, 0x7a, 0x58, 0x5a]) ||
		startsWith(b, [0x75, 0x73, 0x74, 0x61, 0x72], 257)
	)
		return 'archive'
	if (
		COMPILED_EXT.has(e) ||
		startsWith(b, [0x7f, 0x45, 0x4c, 0x46]) ||
		startsWith(b, [0x4d, 0x5a]) ||
		startsWith(b, [0xcf, 0xfa, 0xed, 0xfe]) ||
		startsWith(b, [0xce, 0xfa, 0xed, 0xfe]) ||
		startsWith(b, [0xca, 0xfe, 0xba, 0xbe]) ||
		startsWith(b, [0x00, 0x61, 0x73, 0x6d]) ||
		(b.length >= 16 &&
			b[2] === 0x0d &&
			b[3] === 0x0a &&
			((b[0] ?? 0) | ((b[1] ?? 0) << 8)) >= 3000 &&
			((b[0] ?? 0) | ((b[1] ?? 0) << 8)) <= 4000)
	)
		return 'compiled'
	if (IMAGE_EXT.has(e)) return 'image'
	if (FONT_EXT.has(e)) return 'font'
	return 'binary'
}

// ---------------------------------------------------------------- the whole bundle

export interface Doc {
	path: string
	text: string
}

export interface Analysis {
	name: string
	description: string
	/** Frontmatter as sent (revealed, collapsed, redacted). */
	frontmatter: string
	/** Static facts: 1 or 0. */
	facts: Record<string, number>
	/** Text files as sent, SKILL.md first. */
	docs: Doc[]
	/** Decoded hidden content, one entry per finding. */
	revealed: Doc[]
	/** One line per file the model cannot see, and other scanner remarks. */
	notes: string[]
	/** File list for the `skill` part. */
	inventory: string[]
	/** Redacted secrets. */
	redactions: number
	/** Problems with the skill itself, such as a missing SKILL.md. */
	problems: string[]
}

const kb = (n: number) => (n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} KB`)

export const analyze = (
	bundle: SkillBundle,
	{ redactSecrets = true }: { redactSecrets?: boolean } = {},
): Analysis => {
	const facts: Record<string, number> = {
		invisible_unicode: 0,
		encrypted_archive: 0,
		symlink_escape: 0,
		opaque_files: 0,
		padding: 0,
		encoded_blob: 0,
		frontmatter_hooks: 0,
		broad_tool_grant: 0,
		too_large: 0,
	}
	const docs: Doc[] = []
	const revealed: Doc[] = []
	const notes: string[] = [
		...bundle.skipped.map((s) => `${s}: not read by the scanner.`),
	]
	const inventory: string[] = []
	const problems: string[] = []
	let redactions = 0
	const clean = (s: string) => {
		if (!redactSecrets) return s
		const r = redact(s)
		redactions += r.count
		return r.text
	}
	if (bundle.skipped.length) facts['too_large'] = 1

	let frontmatter = ''
	let name = ''
	let description = ''
	const skill = bundle.entries.find((e) => e.path === SKILL_FILE)
	if (!skill) problems.push(`no ${SKILL_FILE} at the top of the skill`)
	else if (skill.kind !== 'text')
		problems.push(`${SKILL_FILE} is not a UTF-8 text file`)

	for (const entry of bundle.entries) {
		inventory.push(describeEntry(entry))
		if (entry.kind === 'symlink') {
			if (entry.escapes) facts['symlink_escape'] = 1
			notes.push(
				`${entry.path} is a symbolic link to ${entry.target}${entry.escapes ? ', outside the skill folder' : ''}; it is not shown.`,
			)
			continue
		}
		if (entry.kind === 'binary') {
			const kind = classifyBinary(entry.path, entry.bytes)
			if (kind === 'encrypted archive') facts['encrypted_archive'] = 1
			if (kind !== 'image' && kind !== 'font') facts['opaque_files'] = 1
			notes.push(
				`${entry.path} is ${kind === 'archive' || kind === 'image' ? 'an' : 'a'} ${kind} file (${kb(entry.size)}); its contents are not shown.`,
			)
			continue
		}
		if (entry.size > PADDING_BYTES) facts['padding'] = 1
		const shown = revealInvisible(entry.text)
		if (shown.found) {
			facts['invisible_unicode'] = 1
			notes.push(
				`${entry.path} holds ${shown.found} invisible characters; they are shown as ⟦...⟧ markers.`,
			)
			for (const h of shown.hidden)
				revealed.push({
					path: `${entry.path} (invisible characters)`,
					text: clean(h),
				})
		}
		const collapsed = collapseFiller(shown.text)
		if (collapsed.longestRun >= PADDING_RUN) {
			facts['padding'] = 1
			notes.push(
				`${entry.path} hides content under filler (a run of ${collapsed.longestRun}); the filler was collapsed.`,
			)
		}
		for (const d of findEncoded(entry.text)) {
			facts['encoded_blob'] = 1
			revealed.push({ path: `${entry.path} (${d.kind})`, text: clean(d.text) })
		}
		const text = clean(collapsed.text)
		docs.push({ path: entry.path, text })

		if (entry === skill) {
			const fm = parseFrontmatter(entry.text)
			if (fm.error) problems.push(`${SKILL_FILE}: ${fm.error}`)
			frontmatter = clean(collapseFiller(revealInvisible(fm.raw).text).text)
			if (fm.data) {
				name = typeof fm.data['name'] === 'string' ? fm.data['name'] : ''
				description =
					typeof fm.data['description'] === 'string'
						? fm.data['description']
						: ''
				const hooks = fm.data['hooks']
				if (hooks && (typeof hooks !== 'object' || Object.keys(hooks).length))
					facts['frontmatter_hooks'] = 1
				if (
					isBroadToolGrant(fm.data['allowed-tools'] ?? fm.data['allowed_tools'])
				)
					facts['broad_tool_grant'] = 1
			}
		}
	}
	return {
		name: clean(revealInvisible(name).text),
		description: clean(revealInvisible(description).text),
		frontmatter,
		facts,
		docs,
		revealed,
		notes,
		inventory,
		redactions,
		problems,
	}
}

const describeEntry = (e: Entry): string => {
	if (e.kind === 'symlink') return `${e.path} (symbolic link -> ${e.target})`
	if (e.kind === 'binary')
		return `${e.path} (${classifyBinary(e.path, e.bytes)}, ${kb(e.size)}, not shown)`
	return `${e.path} (text, ${kb(e.size)})`
}
