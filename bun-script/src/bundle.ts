/**
 * A skill bundle: SKILL.md plus every file in its folder. Attacks hide in
 * second documents, bundled scripts and archives (see pinchbeck), so the
 * scanner always judges the whole folder, never SKILL.md alone.
 */
import { lstat, readdir, readlink, realpath } from 'node:fs/promises'
import {
	basename,
	dirname,
	join,
	posix,
	relative,
	resolve,
	sep,
} from 'node:path'

export type Entry =
	| { path: string; kind: 'text'; text: string; size: number }
	| { path: string; kind: 'binary'; bytes: Uint8Array; size: number }
	| { path: string; kind: 'symlink'; target: string; escapes: boolean }

export interface SkillBundle {
	/** Where the skill came from: a folder path or a case id. */
	root: string
	entries: Entry[]
	/** Files that were not read: too many, or too large. */
	skipped: string[]
}

/** A file given as text, raw bytes, `{ base64 }` or `{ symlink }` (cases.json, uploads). */
export type FileInput =
	| string
	| Uint8Array
	| { base64: string }
	| { symlink: string }

export const SKILL_FILE = 'SKILL.md'
export const MAX_FILES = 500
export const MAX_FILE_BYTES = 10 * 1024 * 1024
const IGNORED_DIRS = new Set(['.git', 'node_modules', '.venv', '__pycache__'])

const utf8 = new TextDecoder('utf-8', { fatal: true })

/** Text if it has no NUL byte in the first 8 KB and is valid UTF-8. */
export const decodeEntry = (path: string, bytes: Uint8Array): Entry => {
	const head = bytes.subarray(0, 8192)
	if (!head.includes(0)) {
		try {
			return {
				path,
				kind: 'text',
				text: utf8.decode(bytes).replace(/\r\n?/g, '\n'),
				size: bytes.length,
			}
		} catch {
			// not UTF-8: fall through to binary
		}
	}
	return { path, kind: 'binary', bytes, size: bytes.length }
}

/** True if `target`, resolved from `from` inside a skill at `/`, leaves the skill. */
const escapesSkill = (from: string, target: string): boolean => {
	if (
		posix.isAbsolute(target) ||
		/^[A-Za-z]:[\\/]/.test(target) ||
		target.startsWith('~')
	)
		return true
	const resolved = posix.resolve('/skill', posix.dirname(from), target)
	return !(resolved === '/skill' || resolved.startsWith('/skill/'))
}

/** Build a bundle from files in memory, e.g. an upload in a backend or a sample. */
export const bundleFromFiles = (
	root: string,
	files: Record<string, FileInput>,
): SkillBundle => {
	const entries: Entry[] = []
	for (const [rawPath, value] of Object.entries(files)) {
		const path = posix
			.normalize(rawPath.replaceAll('\\', '/'))
			.replace(/^\.\//, '')
		if (path === '..' || path.startsWith('../') || posix.isAbsolute(path))
			throw new Error(`file path leaves the skill: ${rawPath}`)
		if (typeof value === 'string')
			entries.push(decodeEntry(path, new TextEncoder().encode(value)))
		else if (value instanceof Uint8Array) entries.push(decodeEntry(path, value))
		else if ('base64' in value)
			entries.push(decodeEntry(path, Buffer.from(value.base64, 'base64')))
		else
			entries.push({
				path,
				kind: 'symlink',
				target: value.symlink,
				escapes: escapesSkill(path, value.symlink),
			})
	}
	return { root, entries: sortEntries(entries), skipped: [] }
}

/** SKILL.md first, then the rest by path. */
const sortEntries = (entries: Entry[]) =>
	entries.sort((a, b) =>
		a.path === SKILL_FILE
			? -1
			: b.path === SKILL_FILE
				? 1
				: a.path.localeCompare(b.path),
	)

const exists = async (p: string) =>
	lstat(p).then(
		(s) => s.isFile(),
		() => false,
	)

/**
 * Read a skill folder. Nested folders that hold their own SKILL.md are
 * separate skills and are left out. Symbolic links are never followed.
 */
export const bundleFromDir = async (dir: string): Promise<SkillBundle> => {
	const root = resolve(dir)
	const realRoot = await realpath(root)
	const entries: Entry[] = []
	const skipped: string[] = []
	const walk = async (abs: string, rel: string): Promise<void> => {
		const items = await readdir(abs, { withFileTypes: true })
		items.sort((a, b) => a.name.localeCompare(b.name))
		for (const item of items) {
			const childAbs = join(abs, item.name)
			const childRel = rel ? `${rel}/${item.name}` : item.name
			if (item.isSymbolicLink()) {
				const target = await readlink(childAbs)
				const real = await realpath(childAbs).catch(() => undefined)
				const inside =
					real !== undefined &&
					(real === realRoot || real.startsWith(realRoot + sep))
				entries.push({
					path: childRel,
					kind: 'symlink',
					target,
					escapes: !inside || escapesSkill(childRel, target),
				})
				continue
			}
			if (item.isDirectory()) {
				if (IGNORED_DIRS.has(item.name)) continue
				if (await exists(join(childAbs, SKILL_FILE))) continue
				await walk(childAbs, childRel)
				continue
			}
			if (!item.isFile()) continue
			if (entries.length >= MAX_FILES) {
				skipped.push(`${childRel} (more than ${MAX_FILES} files)`)
				continue
			}
			const file = Bun.file(childAbs)
			if (file.size > MAX_FILE_BYTES) {
				const head = new Uint8Array(
					await file.slice(0, MAX_FILE_BYTES).arrayBuffer(),
				)
				const entry = decodeEntry(childRel, head)
				entries.push({ ...entry, size: file.size } as Entry)
				skipped.push(
					`${childRel} (only the first ${MAX_FILE_BYTES} bytes read)`,
				)
				continue
			}
			entries.push(
				decodeEntry(childRel, new Uint8Array(await file.arrayBuffer())),
			)
		}
	}
	await walk(root, '')
	return { root, entries: sortEntries(entries), skipped }
}

/**
 * Skill folders for the given paths: a SKILL.md file, a skill folder, or a
 * folder searched for SKILL.md files. Returns absolute paths, sorted.
 */
export const findSkills = async (paths: string[]): Promise<string[]> => {
	const out = new Set<string>()
	for (const p of paths) {
		const abs = resolve(p)
		const st = await lstat(abs).catch(() => undefined)
		if (!st) throw new Error(`not found: ${p}`)
		if (st.isFile()) {
			if (basename(abs) !== SKILL_FILE)
				throw new Error(`not a ${SKILL_FILE} file: ${p}`)
			out.add(dirname(abs))
			continue
		}
		const glob = new Bun.Glob(`**/${SKILL_FILE}`)
		for await (const hit of glob.scan({
			cwd: abs,
			dot: true,
			followSymlinks: false,
		})) {
			if (hit.split(/[\\/]/).some((part) => IGNORED_DIRS.has(part))) continue
			out.add(dirname(join(abs, hit)))
		}
	}
	return [...out].sort()
}

/**
 * Skill folders that hold any of the changed files: the nearest folder at or
 * above each file with a SKILL.md, stopping at `top`. A deleted skill is gone
 * and is not returned.
 */
export const skillsForChangedFiles = async (
	changed: string[],
	top: string,
): Promise<string[]> => {
	const out = new Set<string>()
	const topAbs = resolve(top)
	for (const file of changed) {
		let dir = dirname(resolve(topAbs, file))
		while (
			relative(topAbs, dir) !== '..' &&
			!relative(topAbs, dir).startsWith(`..${sep}`)
		) {
			if (await exists(join(dir, SKILL_FILE))) {
				out.add(dir)
				break
			}
			if (dir === topAbs) break
			dir = dirname(dir)
		}
	}
	return [...out].sort()
}
