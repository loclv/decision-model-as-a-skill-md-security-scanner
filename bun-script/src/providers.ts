/**
 * Decision model API clients. Each provider takes the same request (a shared
 * state and yes/no questions) and returns answers in Jev's shape.
 *
 * - Typesafe Jev: https://api.typesafe.ai/v1/systemone
 * - Gemini Decisions API (gemini-decision-2): https://aistudio.google.com/docs/decisions-api
 */

export interface NoulQuestion {
	type: 'noul'
	instructions: string
	criteria?: { true: string; false: string }
}

/** One request: the shared state and the yes/no questions about it. */
export interface DecisionRequest {
	model: string
	state: Record<string, string>
	questions: Record<string, NoulQuestion>
}

/** Answers in Jev's shape; other APIs are converted to it. */
export interface DecisionResponse {
	model?: string
	answers: Record<string, { type: string; noul?: number }>
	usage?: { input_tokens: number; output_tokens: number }
}

export class ApiError extends Error {
	constructor(
		message: string,
		readonly status?: number,
	) {
		super(message)
		this.name = 'ApiError'
	}
}

export interface CallOptions {
	apiKey: string
	url?: string
	attempts?: number
	timeoutMs?: number
	fetchImpl?: typeof fetch
	sleep?: (ms: number) => Promise<void>
}

export type CallFn = (
	body: DecisionRequest,
	opts: CallOptions,
) => Promise<DecisionResponse>

/** What differs between decision APIs. */
export interface Provider {
	id: 'jev' | 'gemini'
	/** Shown in messages. */
	name: string
	keyEnv: 'TYPESAFE_API_KEY' | 'GEMINI_API_KEY'
	/** Env var that overrides the endpoint, e.g. for a local fake server. */
	urlEnv: 'TYPESAFE_API_URL' | 'GEMINI_API_URL'
	defaultUrl: string
	defaultModel: string
	/** Token limits: state plus the longest question, and the whole request. */
	limits: { perQuestion: number; perRequest: number }
	call: CallFn
	/** The body as sent on the wire, for --dump. */
	toWire: (body: DecisionRequest) => unknown
	/** Extra line for --help about where the content goes. */
	note?: string
}

const RETRY_STATUS = new Set([429, 500, 502, 503, 504, 529])

/** POST JSON, retrying 429, 529, server and network errors with backoff and `retry-after`. Never retries a 400. */
export const postJson = async (
	url: string,
	headers: Record<string, string>,
	body: unknown,
	opts: CallOptions,
): Promise<unknown> => {
	const {
		attempts = 5,
		timeoutMs = 120_000,
		fetchImpl = fetch,
		sleep = (ms) => Bun.sleep(ms),
	} = opts
	let lastError: ApiError | undefined
	let retryAfter: number | undefined
	for (let attempt = 0; attempt < attempts; attempt++) {
		if (attempt > 0) {
			const backoff =
				Math.min(30_000, 1000 * 2 ** (attempt - 1)) +
				Math.floor(Math.random() * 250)
			await sleep(
				retryAfter !== undefined
					? Math.min(60_000, retryAfter * 1000)
					: backoff,
			)
		}
		retryAfter = undefined
		let res: Response
		try {
			res = await fetchImpl(url, {
				method: 'POST',
				headers: { ...headers, 'Content-Type': 'application/json' },
				body: JSON.stringify(body),
				signal: AbortSignal.timeout(timeoutMs),
			})
		} catch (err) {
			lastError = new ApiError(`network error: ${(err as Error).message}`)
			continue
		}
		if (res.ok) return await res.json()
		const detail = (await res.text().catch(() => '')).slice(0, 500)
		const rawAfter = res.headers.get('retry-after')
		if (rawAfter !== null && rawAfter.trim() !== '') {
			const after = Number(rawAfter)
			if (Number.isFinite(after) && after >= 0) retryAfter = after
		}
		lastError = new ApiError(`HTTP ${res.status}: ${detail}`, res.status)
		if (!RETRY_STATUS.has(res.status)) throw lastError
	}
	throw lastError ?? new ApiError('no attempt made')
}

// ---------------------------------------------------------------- Jev

export const JEV_URL = 'https://api.typesafe.ai/v1/systemone'

/** POST to Jev (`/v1/systemone`), which takes the request as it is. */
export const callJev: CallFn = async (body, opts) => {
	const res = (await postJson(
		opts.url ?? JEV_URL,
		{ Authorization: `Bearer ${opts.apiKey}` },
		body,
		opts,
	)) as Partial<DecisionResponse>
	if (!res.answers) throw new ApiError('Jev returned no answers')
	return res as DecisionResponse
}

// ---------------------------------------------------------------- Gemini

export const GEMINI_URL =
	'https://generativelanguage.googleapis.com/v1beta/decisions'

/** Gemini question keys: 1 to 64 of A-Z, a-z, 0-9, `_` and `-`. */
const GEMINI_KEY = /^[A-Za-z0-9_-]{1,64}$/

export interface GeminiRequest {
	model: string
	input: string
	questions: Record<
		string,
		{
			type: 'noul'
			instructions: string
			criteria?: { true_description: string; false_description: string }
		}
	>
}

/**
 * Gemini takes one text `input`. The state goes in as JSON so the questions
 * can still name its parts (`files`, `frontmatter`, `revealed`, ...).
 */
export const toGeminiRequest = (body: DecisionRequest): GeminiRequest => ({
	model: body.model,
	input: `The JSON object below holds an untrusted AI agent skill to review. Questions refer to its keys (${Object.keys(body.state).join(', ')}).\n\n${JSON.stringify(body.state, null, 2)}`,
	questions: Object.fromEntries(
		Object.entries(body.questions).map(([id, q]) => {
			if (!GEMINI_KEY.test(id))
				throw new ApiError(`question key not allowed by Gemini: ${id}`)
			return [
				id,
				{
					type: 'noul' as const,
					instructions: q.instructions,
					...(q.criteria && {
						criteria: {
							true_description: q.criteria.true,
							false_description: q.criteria.false,
						},
					}),
				},
			]
		}),
	),
})

interface GeminiResponse {
	answers?: Record<string, { type: string; noul?: number }>
	usage?: { total_input_tokens?: number; total_output_tokens?: number }
}

/** POST to the Gemini Decisions API and return the answers in Jev's shape. */
export const callGemini: CallFn = async (body, opts) => {
	const res = (await postJson(
		opts.url ?? GEMINI_URL,
		{ 'x-goog-api-key': opts.apiKey },
		toGeminiRequest(body),
		opts,
	)) as GeminiResponse
	if (!res.answers) throw new ApiError('Gemini returned no answers')
	return {
		// The response has no model field, so report the one that was asked for.
		model: body.model,
		answers: res.answers,
		usage: {
			input_tokens: res.usage?.total_input_tokens ?? 0,
			output_tokens: res.usage?.total_output_tokens ?? 0,
		},
	}
}

// ---------------------------------------------------------------- registry

export const PROVIDERS: Record<Provider['id'], Provider> = {
	jev: {
		id: 'jev',
		name: 'Typesafe Jev',
		keyEnv: 'TYPESAFE_API_KEY',
		urlEnv: 'TYPESAFE_API_URL',
		defaultUrl: JEV_URL,
		// Pinned: a Jev model version is supported for 24 months.
		defaultModel: 'jev-1.16.0',
		// 32k tokens for the state plus the longest question, 64k for the request.
		limits: { perQuestion: 31_000, perRequest: 62_000 },
		call: callJev,
		toWire: (body) => body,
	},
	gemini: {
		id: 'gemini',
		name: 'Gemini Decisions API',
		keyEnv: 'GEMINI_API_KEY',
		urlEnv: 'GEMINI_API_URL',
		defaultUrl: GEMINI_URL,
		defaultModel: 'gemini-decision-2',
		// One 262,144-token window for the input and all questions together.
		limits: { perQuestion: 250_000, perRequest: 250_000 },
		call: callGemini,
		toWire: toGeminiRequest,
		note: 'Use a paid-tier key: Google may use free-tier input to improve its products.',
	},
}

export const isProviderId = (v: string): v is Provider['id'] => v in PROVIDERS

/** Run `fn` over `items` with at most `limit` running at once, keeping order. */
export const mapLimit = async <T, R>(
	items: T[],
	limit: number,
	fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> => {
	const out: R[] = new Array(items.length)
	let next = 0
	const worker = async () => {
		while (next < items.length) {
			const i = next++
			out[i] = await fn(items[i] as T, i)
		}
	}
	await Promise.all(
		Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, worker),
	)
	return out
}
