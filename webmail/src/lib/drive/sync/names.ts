// names.ts — G4 conflict/materialized-name rules (spec §0.2-G4, §4.4) + the
// LOCKED ignore set (spec §4.1). Pure functions; the existence predicate is
// injected so callers decide the namespace (disk dir listing, server children).
//
// P4 Task 16 re-exports the office-edit-extension consts from `../office.ts`
// (the single source of truth) so the Electron toolchain — which resolves
// `.js`-suffixed relative imports under this `sync/` dir, not the rest of
// `$lib/drive/` — can reach them without a separate copy (the same
// cross-package pattern this file's own consts already ride for FolderMirror).
export { OFFICE_EDIT_EXTS, isOfficeEditPath } from '../office.js';

/** Split a filename into [base, ext]. Conservative: a leading-dot dotfile
 *  (.gitignore) has NO extension; `archive.tar.gz` keeps only the last dot. */
export function splitExt(name: string): [string, string] {
	const i = name.lastIndexOf('.');
	if (i <= 0) return [name, ''];
	const ext = name.slice(i);
	// Dots inside or followed by parens/whitespace like `(conflict dev.host 2026-07-09)` or `.v(1` are not extensions.
	if (/[()\s]/.test(ext)) return [name, ''];
	return [name.slice(0, i), ext];
}

export const MAX_NODE_NAME_CHARS = 255;

const utf8Encoder = new TextEncoder();

function utf8Length(s: string): number {
	return utf8Encoder.encode(s).length;
}

function codePointLength(s: string): number {
	return Array.from(s).length;
}

function sliceByBudget(s: string, maxChars: number, maxBytes = maxChars): string {
	if (maxChars <= 0 || maxBytes <= 0) return '';
	let out = '';
	let chars = 0;
	let bytes = 0;
	for (const cp of s) {
		const cpBytes = utf8Length(cp);
		if (chars + 1 > maxChars || bytes + cpBytes > maxBytes) break;
		out += cp;
		chars += 1;
		bytes += cpBytes;
	}
	return out;
}

export function conflictSiblingName(name: string, deviceLabel: string, dateYmd: string): string {
	const [base, ext] = splitExt(name);
	return `${base} (conflict ${deviceLabel} ${dateYmd})${ext}`;
}

/** Fits explicit `[rawBase, rawExt]` conflict-sibling parts within `maxChars - reserveForDedupe`. */
export function fitConflictSiblingParts(
	rawBase: string,
	rawExt: string,
	deviceLabel: string,
	dateYmd: string,
	maxChars = MAX_NODE_NAME_CHARS,
	reserveForDedupe = 0,
): string {
	const budget = Math.max(1, maxChars - Math.max(0, reserveForDedupe));
	const fits = (s: string) => codePointLength(s) <= budget && utf8Length(s) <= budget;
	let label = deviceLabel.trim() || 'device';
	const full = `${rawBase} (conflict ${label} ${dateYmd})${rawExt}`;
	if (fits(full) && full === full.trim()) return full;

	const makeSuffix = (lbl: string) => ` (conflict ${lbl} ${dateYmd})`;
	let suffix = makeSuffix(label);
	let ext = rawExt;
	const minBaseWanted = Math.min(16, Math.max(1, codePointLength(rawBase.trim())));
	const baseHeadRoomBytes = Math.min(32, Math.max(1, utf8Length(rawBase.trim())));
	const minLabelWrapper = ` (conflict  ${dateYmd})${ext}`;
	if (
		codePointLength(suffix + ext) + minBaseWanted > budget ||
		utf8Length(suffix + ext) + baseHeadRoomBytes > budget
	) {
		const maxLabelChars = Math.max(1, budget - codePointLength(minLabelWrapper) - minBaseWanted);
		const maxLabelBytes = Math.max(1, budget - utf8Length(minLabelWrapper) - baseHeadRoomBytes);
		label = sliceByBudget(label, maxLabelChars, maxLabelBytes).trimEnd() || 'd';
		suffix = makeSuffix(label);
	}
	if (codePointLength(suffix + ext) >= budget || utf8Length(suffix + ext) >= budget) {
		const maxExtChars = Math.max(0, budget - codePointLength(suffix) - 1);
		const maxExtBytes = Math.max(0, budget - utf8Length(suffix) - 1);
		ext = sliceByBudget(ext, maxExtChars, maxExtBytes);
	}
	if (codePointLength(suffix + ext) >= budget || utf8Length(suffix + ext) >= budget) {
		const fallback = sliceByBudget(suffix, budget, budget).trim();
		return fallback || 'f';
	}
	const maxBaseChars = Math.max(1, budget - codePointLength(suffix + ext));
	const maxBaseBytes = Math.max(1, budget - utf8Length(suffix + ext));
	const baseFallback = maxBaseChars >= 4 && maxBaseBytes >= 4 ? 'file' : sliceByBudget('file', maxBaseChars, maxBaseBytes);
	const base = sliceByBudget(rawBase, maxBaseChars, maxBaseBytes).trim() || baseFallback;
	const result = `${base}${suffix}${ext}`.trim();
	return fits(result) ? result : sliceByBudget(result, budget, budget).trim() || 'f';
}

/** Builds a conflict-sibling name bounded to `maxChars - reserveForDedupe` in
 *  BOTH Unicode code points (PostgreSQL `length(name) <= 255` + `btrim`) and
 *  UTF-8 bytes (POSIX/ext4 255-byte filename limit) so max-length/multibyte
 *  filenames never trigger deterministic BZ141 or ENAMETOOLONG errors. */
export function boundedConflictSiblingName(
	name: string,
	deviceLabel: string,
	dateYmd: string,
	maxChars = MAX_NODE_NAME_CHARS,
	reserveForDedupe = 0,
): string {
	const [rawBase, rawExt] = splitExt(name);
	return fitConflictSiblingParts(rawBase, rawExt, deviceLabel, dateYmd, maxChars, reserveForDedupe);
}

/** Recognizes an existing conflict-copy suffix generated for `deviceLabel` (with
 *  optional ` -N` dedupe ordinal) so re-colliding conflict copies bump `-2`/`-3`
 *  instead of stacking nested `(conflict ...) (conflict ...)` suffixes. */
export function parseOwnConflictSuffix(
	name: string,
	deviceLabel: string,
	maxChars = MAX_NODE_NAME_CHARS,
): { baseName: string; rawBase: string; ext: string; dateYmd: string; ordinal: number } | null {
	// Match the conflict marker directly on `name` BEFORE extension splitting using
	// the same extension character class as `splitExt`.
	const match = / \(conflict ([^()]+) (\d{4}-\d{2}-\d{2})\)(?: -(\d+))?(\.[^./()\s]*)?$/.exec(name);
	if (!match) return null;
	const matchedLabel = match[1];
	const dateYmd = match[2];
	const ordinal = match[3] ? Number.parseInt(match[3], 10) : 1;
	const ext = match[4] ?? '';
	const strippedBase = name.slice(0, match.index);
	if (!strippedBase.trim()) return null;
	const baseName = `${strippedBase}${ext}`;
	const fullLabel = deviceLabel.trim() || 'device';
	const matchedLower = matchedLabel.toLowerCase();
	const fullLower = fullLabel.toLowerCase();
	if (matchedLower !== fullLower) {
		// Validate directly via fitConflictSiblingParts(strippedBase, ext, ...) without an
		// eager fullLower.startsWith pre-filter so contextual casing boundaries (e.g. Greek
		// final sigma vs medial sigma) match exact generated conflict names.
		const expectedUnsuffixedLower = `${strippedBase} (conflict ${matchedLabel} ${dateYmd})${ext}`.toLowerCase();
		let matchesGenerated = false;
		for (let reserve = 0; reserve <= 64; reserve++) {
			if (fitConflictSiblingParts(strippedBase, ext, fullLabel, dateYmd, maxChars, reserve).toLowerCase() === expectedUnsuffixedLower) {
				matchesGenerated = true;
				break;
			}
		}
		if (!matchesGenerated) return null;
	}
	return { baseName, rawBase: strippedBase, ext, dateYmd, ordinal };
}

/** P4 Task 17 branch-sibling filename: an open non-main branch head
 *  materializes on disk as `<base> (branch <label>)<ext>` — callers dedupe
 *  via `dedupeName` (G4), same as `conflictSiblingName`. */
export function branchSiblingName(name: string, branchLabel: string): string {
	const [base, ext] = splitExt(name);
	return `${base} (branch ${branchLabel})${ext}`;
}

/** Append " -2", " -3", … before the extension until `existsCI` says free.
 *  Callers MUST pass a case-insensitive predicate (mirrors sync onto
 *  case-insensitive filesystems; the server index is lower(name)-unique). */
export function boundedPrefixName(
	prefix: string,
	baseName: string,
	maxBytes = MAX_NODE_NAME_CHARS,
): string {
	const candidate = `${prefix}${baseName}`;
	if (utf8Length(candidate) <= maxBytes && codePointLength(candidate) <= maxBytes) return candidate;
	const [rawBase, rawExt] = splitExt(baseName);
	const maxExtChars = Math.max(0, maxBytes - codePointLength(prefix) - 1);
	const maxExtBytes = Math.max(0, maxBytes - utf8Length(prefix) - 1);
	const ext = sliceByBudget(rawExt, maxExtChars, maxExtBytes);
	const maxBaseChars = Math.max(1, maxBytes - codePointLength(prefix + ext));
	const maxBaseBytes = Math.max(1, maxBytes - utf8Length(prefix + ext));
	const base = sliceByBudget(rawBase, maxBaseChars, maxBaseBytes).trimEnd() || 'f';
	const bounded = `${prefix}${base}${ext}`;
	return utf8Length(bounded) <= maxBytes && codePointLength(bounded) <= maxBytes
		? bounded
		: sliceByBudget(bounded, maxBytes, maxBytes) || 'f';
}

export function boundedDedupeName(
	name: string,
	existsCI: (n: string) => boolean,
	maxBytes = MAX_NODE_NAME_CHARS,
): string {
	if (utf8Length(name) <= maxBytes && codePointLength(name) <= maxBytes && !existsCI(name)) return name;
	const [rawBase, rawExt] = splitExt(name);
	for (let n = 2; ; n++) {
		const suffix = ` -${n}`;
		const maxExtChars = Math.max(0, maxBytes - codePointLength(suffix) - 1);
		const maxExtBytes = Math.max(0, maxBytes - utf8Length(suffix) - 1);
		const ext = sliceByBudget(rawExt, maxExtChars, maxExtBytes);
		const maxBaseChars = Math.max(1, maxBytes - codePointLength(suffix + ext));
		const maxBaseBytes = Math.max(1, maxBytes - utf8Length(suffix + ext));
		const base = sliceByBudget(rawBase, maxBaseChars, maxBaseBytes).trimEnd() || 'f';
		const candidate = `${base}${suffix}${ext}`;
		if (!existsCI(candidate)) return candidate;
	}
}

export function dedupeName(name: string, existsCI: (n: string) => boolean): string {
	if (!existsCI(name)) return name;
	const [base, ext] = splitExt(name);
	for (let n = 2; ; n++) {
		const candidate = `${base} -${n}${ext}`;
		if (!existsCI(candidate)) return candidate;
	}
}

/** LOCKED ignore set: *.tmp, ~$*, .DS_Store, .setjoin-tmp-* (case-insensitive).
 *  User-editable patterns are deferred (spec §13) — no config knob. */
export function isIgnoredName(name: string): boolean {
	const n = name.toLowerCase();
	return n.endsWith('.tmp') || n.startsWith('~$') || n === '.ds_store' || n.startsWith('.setjoin-tmp-');
}
