import type { DriveVersion } from '$lib/drive/api';
import type { Locale } from '$lib/i18n';
import { uniqueRelationshipIds } from '../compatibility';

// The native open receipt carries no verified macro-to-action mapping.
// Neither package metadata nor URL parameters can establish native_action_equivalent.
const en = {
	mode: 'Microsoft Word compatibility mode',
	macros: 'VBA macros never run',
	unsupported: 'Read-only. WordSet can’t safely edit some OOXML structures in this file. The preview may omit content.',
	protected: 'This version is protected from deletion. You can’t replace it.',
	unknown: 'Version protection could not be verified. Saving is disabled.'
};
export const wordLabels = {
	en,
	zh: {
		mode: 'Microsoft Word 兼容模式',
		macros: '不会运行 VBA 宏',
		unsupported: '只读。合集文档无法安全编辑此文件中的部分 OOXML 结构。预览可能缺少部分内容。',
		protected: '此版本受删除保护，无法替换。',
		unknown: '无法验证版本保护状态，已禁用保存。'
	},
	de: {
		mode: 'Microsoft Word-Kompatibilitätsmodus',
		macros: 'VBA-Makros werden nie ausgeführt',
		unsupported: 'Schreibgeschützt. WordSet kann einige OOXML-Strukturen dieser Datei nicht sicher bearbeiten. Die Vorschau kann unvollständig sein.',
		protected: 'Diese Version ist vor dem Löschen geschützt und kann nicht ersetzt werden.',
		unknown: 'Der Versionsschutz konnte nicht geprüft werden. Speichern ist deaktiviert.'
	}
} satisfies Record<Locale, typeof en>;

export function versionProtection(
	versions: readonly DriveVersion[], versionId: number
): 'clear' | 'protected' | 'unknown' {
	if (!Array.isArray(versions) || !Number.isSafeInteger(versionId) || versionId <= 0) return 'unknown';
	const matches = versions.filter(version => version?.id === versionId);
	if (matches.length !== 1) return 'unknown';
	const { deleteProtected, legalHoldActive, wormActive, effectiveDeleteProtected } = matches[0];
	const flags = [deleteProtected, legalHoldActive, wormActive, effectiveDeleteProtected];
	if (flags.includes(true)) return 'protected';
	if (matches[0].branchId !== null) return 'unknown';
	return flags.every(flag => flag === false) ? 'clear' : 'unknown';
}

export const word = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main';
export type WordParts = Record<string, XMLDocument | undefined>;
export const inspectedParts = [
	'word/document.xml', 'word/comments.xml', 'word/footnotes.xml', 'word/endnotes.xml',
	'docProps/app.xml', '[Content_Types].xml', '_rels/.rels', 'word/_rels/document.xml.rels', 'word/settings.xml'
];
const supportedParts = [
	'[Content_Types].xml', '_rels/.rels', 'word/document.xml', 'word/_rels/document.xml.rels',
	'docProps/app.xml', 'docProps/core.xml', 'docProps/custom.xml', 'word/styles.xml',
	'word/stylesWithEffects.xml', 'word/settings.xml', 'word/webSettings.xml', 'word/fontTable.xml',
	'word/numbering.xml', 'word/theme/theme1.xml'
];

// A conservative UI subset of #993. The preview is lossy even for plain text.
// Passing these checks only permits submitting a complete file for server validation.
const children: Record<string, readonly string[] | undefined> = {
	document: ['body'],
	body: ['p', 'sectPr'],
	sectPr: ['pgSz', 'pgMar', 'cols', 'docGrid'],
	p: ['pPr', 'r'],
	pPr: ['pStyle', 'jc', 'spacing', 'ind', 'keepNext', 'keepLines', 'widowControl', 'rPr'],
	r: ['rPr', 't', 'tab', 'br', 'cr'],
	rPr: ['rStyle', 'rFonts', 'b', 'i', 'u', 'strike', 'color', 'sz', 'szCs', 'lang']
};

function supportedBody(root: Element) {
	if (!root.prefix || root.children.length !== 1 || !root.getElementsByTagNameNS(word, 'p').length) return false;
	for (const node of Array.from(root.getElementsByTagName('*'))) {
		const parent = node.parentElement;
		if (!parent || node.namespaceURI !== word || !children[parent.localName]?.includes(node.localName)) return false;
		if (node.lookupNamespaceURI(root.prefix) !== word) return false;
		if ((node.localName === 'pPr' || node.localName === 'rPr') && node.previousElementSibling) return false;
		if (node.localName === 'sectPr' && node.nextElementSibling) return false;
		if (['tab', 'br', 'cr'].includes(node.localName) && node.hasAttributes()) return false;
		if (node.localName === 't') {
			const text = node.textContent ?? '';
			if (/[\t\r\n]/.test(text) || (text.trim() !== text && node.getAttribute('xml:space') !== 'preserve')) return false;
		} else if (Array.from(node.childNodes).some(child => child.nodeType === Node.TEXT_NODE && child.textContent?.trim())) {
			return false;
		}
	}
	return true;
}

const relationships = 'http://schemas.openxmlformats.org/package/2006/relationships';
const office = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/';
const packageLinks: Record<string, string> = {
	'word/document.xml': office + 'officeDocument',
	'docProps/core.xml': relationships + '/metadata/core-properties',
	'docProps/app.xml': office + 'extended-properties',
	'docProps/custom.xml': office + 'custom-properties'
};

function supportedRelationships(root: Element, names: readonly string[], main: boolean) {
	if (root.namespaceURI !== relationships || root.localName !== 'Relationships' || !uniqueRelationshipIds(root.children)) return false;
	let documents = 0;
	for (const rel of Array.from(root.children)) {
		if (rel.namespaceURI !== relationships || rel.localName !== 'Relationship'
			|| (rel.hasAttribute('TargetMode') && rel.getAttribute('TargetMode') !== 'Internal')) return false;
		const type = rel.getAttribute('Type');
		const target = rel.getAttribute('Target');
		if (!type || !target) return false;
		const path = target.startsWith('/') ? target.slice(1) : main ? target : 'word/' + target;
		if (!names.includes(path)) return false;
		if (main) {
			if (type !== packageLinks[path]) return false;
			if (path === 'word/document.xml') documents++;
		} else {
			const kind = path === 'word/theme/theme1.xml' ? 'theme'
				: /^word\/(styles|stylesWithEffects|settings|webSettings|fontTable|numbering)\.xml$/.exec(path)?.[1];
			if (!kind || type !== office + kind) return false;
		}
	}
	return documents === (main ? 1 : 0);
}

export function supportsWordPackage(parts: WordParts, names: readonly string[]): boolean {
	if (names.some(name => !supportedParts.includes(name)
		&& !(name.endsWith('/') && supportedParts.some(path => path.startsWith(name))))) return false;
	const types = parts['[Content_Types].xml']?.documentElement;
	const root = parts['word/document.xml']?.documentElement;
	const rels = parts['_rels/.rels']?.documentElement;
	const documentRels = parts['word/_rels/document.xml.rels']?.documentElement;
	if (!types || types.namespaceURI !== 'http://schemas.openxmlformats.org/package/2006/content-types'
		|| types.localName !== 'Types' || !root || root.namespaceURI !== word || root.localName !== 'document'
		|| !rels || !supportedRelationships(rels, names, true)
		|| (documentRels && !supportedRelationships(documentRels, names, false))) return false;
	const entries = Array.from(types.children);
	if (entries.some(entry => entry.namespaceURI !== types.namespaceURI
		|| !['Override', 'Default'].includes(entry.localName)
		|| /macro|vba|template|activex/i.test(entry.getAttribute('ContentType') ?? ''))) return false;
	const main = entries.filter(entry => entry.localName === 'Override' && entry.getAttribute('PartName') === '/word/document.xml');
	if (main.length !== 1 || main[0].getAttribute('ContentType') !==
		'application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml') return false;
	const settings = parts['word/settings.xml'];
	if (settings) {
		if (settings.documentElement.namespaceURI !== word || settings.documentElement.localName !== 'settings') return false;
		for (const node of Array.from(settings.getElementsByTagNameNS(word, '*'))) {
			if (node.localName === 'writeProtection') return false;
			if (['trackRevisions', 'documentProtection', 'readOnlyRecommended'].includes(node.localName)) {
				const key = node.localName === 'documentProtection' ? 'enforcement' : 'val';
				if (!['false', 'off', '0'].includes(node.getAttributeNS(word, key) ?? '')) return false;
			}
		}
	}
	return supportedBody(root);
}
