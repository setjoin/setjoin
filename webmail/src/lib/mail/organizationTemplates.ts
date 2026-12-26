import { getText, getTextSerializersFromSchema } from '@tiptap/core';
import { DOMParser, DOMSerializer, type Fragment, type Node, type Schema } from '@tiptap/pm/model';
import { Transform } from '@tiptap/pm/transform';
import { sanitizeTemplateFragment } from '$lib/sanitize';

const fonts = ['Arial, sans-serif', 'Georgia, serif', "'Courier New', monospace"] as const;

export interface TemplateSource {
	readonly id: string;
	readonly name: string;
	readonly html: string;
	readonly fontFamily: string;
	/** Plain text. Never interpreted as markup. */
	readonly signature: string;
}

export interface OrganizationTemplate extends TemplateSource {
	readonly fontFamily: typeof fonts[number];
	readonly content: Fragment;
	readonly plainText: string;
	readonly accessibility: {
		readonly heading: string;
		readonly alt: 'textOnly';
		readonly contrast: 'inherited';
	};
}

// TipTap's default inserts separators for every wrapper (list, item, paragraph,
// quote...). Emit one line per text block and preserve inline serializers for
// hard breaks, mentions and variable chips. A lone BR is a blank paragraph.
export function composePlainText(doc: Node): string {
	const textSerializers = getTextSerializersFromSchema(doc.type.schema);
	const lines: string[] = [];
	doc.descendants((node, _pos, parent, index) => {
		if (node.isTextblock) {
			// StarterKit appends an empty cursor target after a final quote/list.
			if (parent === doc && node === doc.lastChild && index > 0 && !node.content.size &&
				doc.child(index - 1).type.name !== 'paragraph') return false;
			const text = getText(node, { textSerializers });
			lines.push(text === '\n' ? '' : text);
			return false;
		}
		if (node.type.name === 'image' && node.attrs.alt) lines.push(node.attrs.alt);
	});
	return lines.join('\n');
}

// Preview and insertion share the same sanitized document and editor schema.
// Only the allowlisted font mark is added back after stripping author styles.
export function prepareOrganizationTemplate(source: TemplateSource, schema: Schema): OrganizationTemplate {
	const fontFamily = fonts.find((font) => font === source.fontFamily) ?? fonts[0];
	const fragment = sanitizeTemplateFragment(source.html);
	const signature = source.signature.replace(/\r\n?/g, '\n');
	if (signature) {
		const paragraph = document.createElement('p');
		signature.split('\n').forEach((line, index) => {
			if (index) paragraph.append(document.createElement('br'));
			paragraph.append(line);
		});
		fragment.append(paragraph);
	}
	const parsed = DOMParser.fromSchema(schema).parse(fragment);
	const font = schema.marks.textStyle.create({ fontFamily });
	const { doc } = new Transform(parsed).addMark(0, parsed.content.size, font);
	const preview = document.createElement('div');
	preview.append(DOMSerializer.fromSchema(schema).serializeFragment(doc.content));
	return {
		id: source.id,
		name: source.name,
		html: preview.innerHTML,
		content: doc.content,
		plainText: composePlainText(doc),
		fontFamily,
		signature,
		accessibility: {
			heading: preview.querySelector('h2')?.textContent ?? '',
			alt: 'textOnly',
			contrast: 'inherited',
		},
	};
}
