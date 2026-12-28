import type { OrganizationTemplate, TemplateSource } from '$lib/mail/organizationTemplates';
import type { SensitivityChoice } from '$lib/mail/sensitivity';

export const actions = ['copy', 'forward', 'print', 'external-send'] as const;
export type MailAction = typeof actions[number];
export type BannerLabel = SensitivityChoice | 'unknown';

function validRestrictions(value: unknown): value is readonly MailAction[] {
	if (!Array.isArray(value)) return false;
	for (const item of value) {
		if (!actions.some((action) => action === item)) return false;
	}
	return true;
}

// These gates describe this UI only. The caller still owns submission checks.
// Advisory labels cannot override additional restrictions on the message.
export function sensitivityMatrix(value: unknown, blocked: unknown = []) {
	let label: BannerLabel;
	switch (value) {
		case 'normal':
		case 'personal':
		case 'private':
		case 'confidential':
		case 'restricted':
			label = value;
			break;
		default:
			label = 'unknown';
	}
	const restrictions = validRestrictions(blocked) ? blocked : null;
	if (!restrictions) label = 'unknown';
	const advisory = label !== 'unknown' && label !== 'restricted';
	const allows = (action: MailAction) => advisory && restrictions !== null && !restrictions.includes(action);
	return {
		label,
		allowed: {
			copy: allows('copy'),
			forward: allows('forward'),
			print: allows('print'),
			'external-send': allows('external-send'),
		} satisfies Record<MailAction, boolean>,
	};
}

export const safeFonts = [
	'Arial, sans-serif',
	'Georgia, serif',
	"'Courier New', monospace",
] as const satisfies readonly OrganizationTemplate['fontFamily'][];

// Accept only the packaged catalog's attribute-free blocks. This is a small
// input grammar, not a general HTML sanitizer. The preview is always text.
function previewText(html: string): string | null {
	let closing = '';
	const lines: string[] = [];
	for (const part of html.split(/(<h2>|<\/h2>|<p>|<\/p>|<br>)/)) {
		if (!part) continue;
		if (!closing) {
			if (!part.trim()) continue;
			if (part !== '<h2>' && part !== '<p>') return null;
			closing = part === '<p>' ? '</p>' : '</h2>';
		} else if (part === closing) {
			closing = '';
			lines.push('\n');
		} else if (part === '<br>') {
			lines.push('\n');
		} else {
			if (/[<>]/.test(part)) return null;
			lines.push(part);
		}
	}
	const text = lines.join('').trim();
	if (closing || !text) return null;
	return text.replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&quot;', '"')
		.replaceAll('&#39;', "'").replaceAll('&amp;', '&');
}

export function safeTemplate(source: TemplateSource) {
	if (!source || typeof source !== 'object') return null;
	const fields = ['id', 'name', 'html', 'signature', 'fontFamily'];
	if (Object.keys(source).some((field) => !fields.includes(field))) return null;
	const { id, name, html, signature, fontFamily } = source;
	if (typeof id !== 'string' || !/^[a-zA-Z0-9_-]+$/.test(id) ||
		typeof name !== 'string' || !name.trim() || /[<>]/.test(name) ||
		typeof signature !== 'string' || /[<>]/.test(signature) ||
		typeof html !== 'string') return null;
	const font = safeFonts.find((item) => item === fontFamily);
	if (!font) return null;
	const text = previewText(html);
	if (!text) return null;
	return {
		source: { id, name, html, signature, fontFamily: font },
		preview: signature ? text + '\n\n' + signature : text,
	};
}

export function templateOptions(templates: readonly TemplateSource[]) {
	const byId = new Map<string, ReturnType<typeof safeTemplate>>();
	for (const template of templates) {
		if (!template) continue;
		// An ambiguous ID stays unavailable even if a later entry is valid.
		byId.set(template.id, byId.has(template.id) ? null : safeTemplate(template));
	}
	return [...byId.values()].filter((item) => item !== null);
}
