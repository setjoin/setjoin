import { SvelteMap, SvelteSet } from 'svelte/reactivity';

/** Single-card, plain-text exchange. No address-book writes or resource loading. */
export type VCardVersion = '3.0' | '4.0';

const nameParts = ['lastName', 'firstName', 'additionalName', 'prefix', 'suffix'] as const;
const orgParts = ['company', 'department'] as const;
const singles = ['displayName', ...nameParts, ...orgParts, 'jobTitle', 'photoUrl'] as const;
const lists = ['emails', 'phones', 'urls'] as const;
type Single = (typeof singles)[number];
type List = (typeof lists)[number];
type PublicFields = Record<Single, string> & Record<List, readonly string[]>;
export type VCardFields = Readonly<PublicFields>;

export interface VCardPreview {
	readonly version: VCardVersion;
	readonly fields: VCardFields;
	readonly photoAlt: string | null;
	readonly omitted: number;
	readonly duplicates: readonly string[];
}

// Local preview budgets. Count unknown properties and folded bytes, too.
const cardBytes = 64 * 1024;
const lineBytes = 4096;
const maxProperties = 128;
const maxValues = 16;
const utf8 = new TextEncoder();

function checkSize(value: string, limit: number) {
	if (value.length > limit || utf8.encode(value).length > limit) {
		throw new RangeError('vCard size limit exceeded');
	}
}

function checkText(value: string) {
	checkSize(value, lineBytes);
	// Reject unpaired surrogates and controls other than a decoded TEXT newline.
	for (const char of value) {
		if (char !== '\n' && /[\p{Cc}\p{Cs}\p{Zl}\p{Zp}]/u.test(char)) {
			throw new Error('Invalid vCard text');
		}
	}
}

function unfold(input: string): string[] {
	checkSize(input, cardBytes);
	const lines: string[] = [];
	const raw = input.replace(/^\uFEFF/, '').replace(/\r?\n$/, '');
	for (const line of raw.split(/\r?\n/)) {
		if (!line || line.includes('\r')) throw new Error('Invalid vCard line');
		if (/^[ \t]/.test(line)) {
			if (!lines.length) throw new Error('Orphan vCard continuation');
			lines[lines.length - 1] += line.slice(1);
		} else {
			if (lines.length >= maxProperties + 3) throw new RangeError('Too many vCard properties');
			lines.push(line);
		}
	}
	for (const line of lines) checkText(line);
	return lines;
}

// Split structured TEXT before losing the distinction between ";" and "\;".
function decode(value: string, structure?: 'N' | 'ORG'): string[] {
	const components = structure === 'N' ? nameParts.length : structure === 'ORG' ? orgParts.length : 1;
	const parts = [''];
	let escaped = false;
	for (const char of value) {
		if (escaped) {
			if (!'nN\\;,'.includes(char)) throw new Error('Invalid vCard escape');
			parts[parts.length - 1] += char === 'n' || char === 'N' ? '\n' : char;
			escaped = false;
		} else if (char === '\\') {
			escaped = true;
		} else if (char === ',' && structure === 'N') {
			// A scalar name part cannot round-trip a list as distinct values.
			throw new Error('Unsupported vCard name list');
		} else if (char === ';' && components > 1) {
			if (parts.length === components) throw new Error('Unsupported vCard structure');
			parts.push('');
		} else {
			parts[parts.length - 1] += char;
		}
	}
	if (escaped) throw new Error('Incomplete vCard escape');
	return parts;
}

function encode(value: string): string {
	checkText(value);
	return value.replace(/[\\;,]/g, '\\$&').replace(/\n/g, '\\n');
}

// HTTPS references remain inert. Host syntax cannot establish DNS or redirect safety.
function safeReference(value: string): boolean {
	checkSize(value, lineBytes);
	if (!/^https:\/\/[^/\\?#]/i.test(value) || /[\s\\<>"\p{Cc}\p{Cs}]/u.test(value)) return false;
	try {
		const url = new URL(value);
		const host = url.hostname.replace(/\.$/, '');
		return (
			!url.username && !url.password && host.includes('.') &&
			!/(?:^|\.)(?:\d+|localhost|local|internal)$/i.test(host) &&
			host.split('.').every((label) => /^[a-z0-9-]+$/i.test(label))
		);
	} catch {
		return false;
	}
}

function versionOf(value: string): VCardVersion {
	if (value !== '3.0' && value !== '4.0') throw new Error('Unsupported vCard version');
	return value;
}

function valueKey(field: List, value: string): string {
	if (field === 'emails') return value.trim().toLowerCase();
	if (field === 'phones') {
		// Strip visual separators only from numbers, never from a phone-context domain.
		return value.replace(/(^|;ext=|;phone-context=\+)([^;]+)/gi,
			(_, prefix: string, part: string) => prefix + part.replace(/[\s().-]/g, ''));
	}
	return value;
}

function contactValue(field: 'emails' | 'phones', text: string): string {
	checkText(text);
	const value = field === 'phones' ? text.trim().replace(/^tel:/i, '').trim() : text.trim();
	if (text.includes('\n') || /^[a-z][a-z0-9+.-]*:/i.test(value)) return '';
	if (field === 'phones' && !/^[^;]*\d/.test(value)) return '';
	return value;
}

// A colon in a quoted parameter is not the value delimiter.
const contentLine = /^(?:[a-z0-9-]+\.)?([a-z0-9-]+)((?:;[a-z0-9-]+=(?:"[^"]*"|[^":;]+))*):(.*)$/i;

function readProperty(line: string) {
	const property = contentLine.exec(line);
	if (!property) throw new Error('Invalid vCard property');
	const [, rawName, params, raw] = property;
	const name = rawName.toUpperCase();
	if (['BEGIN', 'END', 'VERSION'].includes(name)) throw new Error('Unexpected vCard boundary');
	if (!['FN', 'N', 'ORG', 'TITLE', 'PHOTO', 'EMAIL', 'TEL', 'URL'].includes(name)) return null;
	for (const [, key, value] of params.matchAll(/;([a-z0-9-]+)=("[^"]*"|[^":;]+)/gi)) {
		if (key.toUpperCase() === 'ENCODING') return null;
		if (key.toUpperCase() === 'CHARSET' && !/^(?:UTF-8|"UTF-8")$/i.test(value)) return null;
	}
	if ((name === 'PHOTO' || name === 'URL') && !safeReference(raw)) return null;
	return { name, raw };
}

/** Parse one UTF-8-decoded card. Unknown fields and rejected references leave no raw residue. */
export function parseVCard(input: string, unnamedPhotoAlt = 'Contact photo'): VCardPreview {
	const lines = unfold(input);
	if (lines.shift()?.toUpperCase() !== 'BEGIN:VCARD' || lines.pop()?.toUpperCase() !== 'END:VCARD') {
		throw new Error('Expected one vCard');
	}
	const version = versionOf(/^VERSION:(.+)$/i.exec(lines.shift() ?? '')?.[1] ?? '');
	const fields: Record<Single, string> = {
		displayName: '', lastName: '', firstName: '', additionalName: '', prefix: '', suffix: '',
		company: '', department: '', jobTitle: '', photoUrl: ''
	};
	const values: Record<List, string[]> = { emails: [], phones: [], urls: [] };
	const seen = new SvelteMap<string, string>();
	const duplicates = new SvelteSet<string>();
	let omitted = 0;

	for (const line of lines) {
		const property = readProperty(line);
		if (!property) {
			omitted++;
			continue;
		}
		const { name, raw } = property;
		if (name === 'EMAIL' || name === 'TEL' || name === 'URL') {
			const field = name === 'EMAIL' ? 'emails' : name === 'TEL' ? 'phones' : 'urls';
			const value = field === 'urls' ? raw : contactValue(field, decode(raw)[0]);
			if (!value) {
				omitted++;
				continue;
			}
			const key = valueKey(field, value);
			if (values[field].some((item) => valueKey(field, item) === key)) {
				duplicates.add(name);
				continue;
			}
			if (values[field].length >= maxValues) throw new RangeError('Too many vCard values');
			values[field].push(value);
			continue;
		}
		if (seen.has(name)) {
			if (seen.get(name) !== raw) throw new Error('Ambiguous vCard property: ' + name);
			duplicates.add(name);
			continue;
		}
		seen.set(name, raw);
		if (name === 'PHOTO') fields.photoUrl = raw;
		else if (name === 'FN') fields.displayName = decode(raw)[0];
		else if (name === 'TITLE') fields.jobTitle = decode(raw)[0];
		else {
			const keys: readonly Single[] = name === 'N' ? nameParts : orgParts;
			const parts = decode(raw, name === 'N' ? 'N' : 'ORG');
			keys.forEach((key, index) => {
				fields[key] = parts[index] ?? '';
			});
		}
	}
	if (!seen.has('FN')) throw new Error('Missing vCard FN');
	const label = fields.displayName.trim() || [fields.firstName, fields.lastName].join(' ').trim() ||
		fields.company.trim() || unnamedPhotoAlt.trim() || 'Contact photo';
	return Object.freeze({
		version,
		omitted,
		duplicates: Object.freeze([...duplicates]),
		photoAlt: fields.photoUrl ? label : null,
		fields: Object.freeze({
			...fields,
			emails: Object.freeze(values.emails),
			phones: Object.freeze(values.phones),
			urls: Object.freeze(values.urls)
		})
	});
}

// RFC 6350 counts octets, including the continuation space, but excludes CRLF.
function fold(line: string): string {
	checkSize(line, lineBytes);
	let result = '';
	let width = 0;
	for (const char of line) {
		const size = utf8.encode(char).length;
		if (width + size > 75) {
			result += '\r\n ';
			width = 1;
		}
		result += char;
		width += size;
	}
	return result;
}

/** Only supply fields selected for sharing. Never copy arbitrary contact keys or parameters. */
export function serializeVCard(fields: Partial<VCardFields>, version: VCardVersion = '4.0'): string {
	const lines = ['BEGIN:VCARD', 'VERSION:' + versionOf(version), 'FN:' + encode(fields.displayName ?? '')];
	const structure = (keys: readonly Single[]) => keys.map((key) => encode(fields[key] ?? '')).join(';');
	lines.push('N:' + structure(nameParts));
	if (fields.department) lines.push('ORG:' + structure(orgParts));
	else if (fields.company) lines.push('ORG:' + encode(fields.company));
	if (fields.jobTitle) lines.push('TITLE:' + encode(fields.jobTitle));
	if (fields.photoUrl) {
		if (!safeReference(fields.photoUrl)) throw new Error('Invalid vCard photo');
		lines.push((version === '3.0' ? 'PHOTO;VALUE=URI:' : 'PHOTO:') + fields.photoUrl);
	}
	for (const key of lists) {
		const items = fields[key] ?? [];
		if (items.length > maxValues) throw new RangeError('Too many vCard values');
		for (const item of items) {
			if (!item) continue;
			if (key === 'urls') {
				if (!safeReference(item)) throw new Error('Invalid vCard URL');
				lines.push('URL:' + item);
			} else {
				const value = contactValue(key, item);
				if (!value) throw new Error('Invalid vCard contact value');
				const tag = key === 'emails' ? 'EMAIL:' : version === '3.0' ? 'TEL:' : 'TEL;VALUE=text:';
				lines.push(tag + encode(value));
			}
		}
	}
	lines.push('END:VCARD');
	const wire = lines.map(fold).join('\r\n') + '\r\n';
	checkSize(wire, cardBytes);
	return wire;
}

/** With no base, select fields for sharing. With a reviewed base, replace only chosen fields. */
export function selectVCardFields(
	incoming: VCardFields,
	take: readonly (keyof VCardFields)[],
	base?: VCardFields
): Partial<VCardFields> {
	const result: Partial<PublicFields> = {};
	for (const key of singles) {
		const source = take.includes(key) ? incoming : base;
		if (source) result[key] = source[key];
	}
	for (const key of lists) {
		const source = take.includes(key) ? incoming : base;
		if (source) result[key] = Object.freeze([...source[key]]);
	}
	return Object.freeze(result);
}

/** Candidate indices refer to this exact snapshot. Never pick a winner by order or name. */
export function reviewVCardMerge(incoming: VCardFields, existing: readonly VCardFields[]) {
	const matches = existing.flatMap((current, index) => {
		const matched = (['emails', 'phones'] as const).filter((key) =>
			incoming[key].some((value) => {
				const id = valueKey(key, value);
				return id && current[key].some((item) => valueKey(key, item) === id);
			})
		);
		if (!matched.length) return [];
		const conflicts: (keyof VCardFields)[] = singles.filter((key) =>
			current[key] && incoming[key] && current[key] !== incoming[key]
		);
		for (const key of lists) {
			if (!current[key].length || !incoming[key].length) continue;
			const before = new SvelteSet(current[key].map((value) => valueKey(key, value)));
			const after = new SvelteSet(incoming[key].map((value) => valueKey(key, value)));
			if (before.size !== after.size || [...after].some((id) => !before.has(id))) conflicts.push(key);
		}
		return [Object.freeze({ index, matched: Object.freeze(matched), conflicts: Object.freeze(conflicts) })];
	});
	const status = matches.length === 0 ? 'new' : matches.length === 1 ? 'duplicate' : 'ambiguous';
	return Object.freeze({ status, matches: Object.freeze(matches) } as const);
}
