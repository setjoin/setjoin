type ShortcutHandler = () => void;
type ShortcutOptions = { ctrl?: boolean; meta?: boolean; shift?: boolean };

interface ShortcutEntry {
	key: string;
	handler: ShortcutHandler;
	options: ShortcutOptions;
}

let shortcuts: ShortcutEntry[] = [];
let listenerAdded = false;

function isTypingElement(el: HTMLElement | null): boolean {
	if (!el) return false;
	const tag = el.tagName;
	const contentEditableAttr = el.getAttribute?.('contenteditable');
	const isContentEditable =
		el.isContentEditable ||
		contentEditableAttr === '' ||
		contentEditableAttr === 'true' ||
		contentEditableAttr === 'plaintext-only' ||
		Boolean(el.closest?.('[contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"]'));
	return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || isContentEditable;
}

function handleKeydown(e: KeyboardEvent) {
	if (e.defaultPrevented || e.isComposing || e.keyCode === 229 || e.repeat || e.altKey) return;
	try {
		if (localStorage.getItem('sj-keyboard-shortcuts') === 'false') return;
	} catch {
		// Storage can be blocked. Leave the key alone until the preference is readable.
		return;
	}
	// Never intercept when user is typing in an input, textarea, select, or contenteditable
	const active = document.activeElement as HTMLElement | null;
	const target = e.target as HTMLElement | null;
	// Both activeElement and target can be retargeted to a shadow host.
	const origin = e.composedPath()[0];
	if (
		isTypingElement(active) ||
		isTypingElement(target) ||
		(origin !== target && origin instanceof HTMLElement && isTypingElement(origin))
	) {
		return;
	}

	for (const s of shortcuts) {
		const keyMatch = e.key.toLowerCase() === s.key.toLowerCase();
		const ctrlMatch = s.options.ctrl
			? (e.ctrlKey || e.metaKey)
			: s.options.meta
				? !e.ctrlKey
				: (!e.ctrlKey && !e.metaKey);
		const metaMatch = s.options.meta ? e.metaKey : true;
		const shiftMatch = s.options.shift ? e.shiftKey : true;

		if (keyMatch && ctrlMatch && metaMatch && shiftMatch) {
			e.preventDefault();
			s.handler();
			return;
		}
	}
}

export function registerShortcut(
	key: string,
	handler: ShortcutHandler,
	options: ShortcutOptions = {}
): () => void {
	const entry: ShortcutEntry = { key: key.toLowerCase(), handler, options };
	shortcuts.push(entry);

	if (!listenerAdded) {
		document.addEventListener('keydown', handleKeydown);
		listenerAdded = true;
	}

	// Return cleanup function
	return () => {
		shortcuts = shortcuts.filter((s) => s !== entry);
		if (shortcuts.length === 0 && listenerAdded) {
			document.removeEventListener('keydown', handleKeydown);
			listenerAdded = false;
		}
	};
}

// Pre-defined Gmail-style shortcut map
export const EMAIL_SHORTCUTS = {
	compose: 'c',
	reply: 'r',
	replyAll: 'a',
	forward: 'f',
	archive: 'e',
	delete: '#',
	star: 's',
	snooze: 'z',
	markRead: 'i',
	markUnread: 'u',
	nextMessage: 'j',
	prevMessage: 'k',
	search: '/',
	commandPalette: { key: 'k', ctrl: true },
	undo: 'z',
} as const;
