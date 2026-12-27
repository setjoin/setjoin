import { afterEach, describe, expect, it, vi } from 'vitest';
import { QuickCommands, type QuickCommand } from './quickCommands.svelte';

const key = 'sj-quick-commands:v1:7:42';
const all: QuickCommand[] = ['compose', 'mail', 'calendar', 'contacts'];
const load = () => new QuickCommands(key, () => all);

afterEach(() => {
	vi.restoreAllMocks();
	localStorage.removeItem(key);
});

describe('quick command preferences', () => {
	it('persists unique pins, visible order, removal and the default reset across reloads', () => {
		const prefs = load();
		expect(prefs.pinned).toEqual(['compose', 'calendar']);
		expect(prefs.available).toEqual(['mail', 'contacts']);
		expect(localStorage.getItem(key)).toBeNull();
		prefs.pin('contacts');
		prefs.pin('contacts');
		prefs.move('contacts', -1);
		expect(load().pinned).toEqual(['compose', 'contacts', 'calendar']);
		prefs.move('compose', 1);
		prefs.unpin('calendar');
		expect(load().pinned).toEqual(['contacts', 'compose']);
		prefs.reset();
		expect(load().pinned).toEqual(['compose', 'calendar']);
	});

	it('honors deliberately empty preferences', () => {
		const prefs = load();
		prefs.unpin('compose');
		prefs.unpin('calendar');
		expect(load().pinned).toEqual([]);
		expect(load().available).toEqual(all);
	});

	it('ignores invalid edits, revoked commands and list boundaries without writing', () => {
		const prefs = load();
		const save = vi.spyOn(localStorage, 'setItem');
		prefs.pin('compose');
		prefs.pin('chat');
		prefs.unpin('mail');
		prefs.move('mail', 1);
		prefs.move('compose', -1);
		prefs.move('calendar', 1);
		expect(save).not.toHaveBeenCalled();
	});

	it('moves past a revoked command and leaves its saved slot intact', () => {
		let allowed = all;
		const prefs = new QuickCommands(key, () => allowed);
		prefs.pin('contacts');
		allowed = ['contacts', 'compose'];
		prefs.unpin('calendar');
		prefs.move('contacts', -1);
		expect(prefs.pinned).toEqual(['contacts', 'compose']);
		expect(prefs.available).toEqual([]);
		expect(load().pinned).toEqual(['contacts', 'calendar', 'compose']);
	});

	it.each(['{', 'null', '{}', '[42]', '["unknown"]', '["calendar","calendar"]', ' '.repeat(1024) + '[]'])(
		'falls back safely without rewriting corrupt data (case %#)', raw => {
			localStorage.setItem(key, raw);
			expect(load().pinned).toEqual(['compose', 'calendar']);
			expect(localStorage.getItem(key)).toBe(raw);
		}
	);

	it('keeps edits in memory when storage is blocked and recovers on the next edit', () => {
		vi.spyOn(localStorage, 'getItem').mockImplementationOnce(() => { throw new Error('blocked'); });
		vi.spyOn(localStorage, 'setItem').mockImplementationOnce(() => { throw new Error('quota'); });
		const prefs = load();
		prefs.pin('mail');
		expect(prefs.unsaved).toBe(true);
		expect(prefs.pinned).toEqual(['compose', 'calendar', 'mail']);
		prefs.unpin('compose');
		expect(prefs.unsaved).toBe(false);
		expect(load().pinned).toEqual(['calendar', 'mail']);
	});
});
