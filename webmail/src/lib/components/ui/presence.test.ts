import { describe, it, expect } from 'vitest';
import {
	resolveLocalPresence,
	LOCAL_PRESENCE_META,
	type LocalPresence,
} from './presence';

const ALL_STATES: LocalPresence[] = ['available', 'busy', 'dnd', 'away', 'offline'];

describe('presence.ts — local presence & federation omission guard', () => {
	it.each(ALL_STATES)('resolves valid intra-org state %s when neither federated nor external', (state) => {
		expect(resolveLocalPresence({ presence: state })).toBe(state);
		expect(resolveLocalPresence({ presence: state, federated: false, external: false })).toBe(state);
	});

	it.each(ALL_STATES)('fail-closes to undefined when federated=true (even for %s)', (state) => {
		expect(resolveLocalPresence({ presence: state, federated: true })).toBeUndefined();
		expect(resolveLocalPresence({ presence: state, federated: true, external: false })).toBeUndefined();
	});

	it.each(ALL_STATES)('fail-closes to undefined when external=true (even for %s)', (state) => {
		expect(resolveLocalPresence({ presence: state, external: true })).toBeUndefined();
		expect(resolveLocalPresence({ presence: state, federated: false, external: true })).toBeUndefined();
	});

	it('fail-closes to undefined when both federated and external are true', () => {
		expect(resolveLocalPresence({ presence: 'available', federated: true, external: true })).toBeUndefined();
	});

	it.each(['true', 1, null])('omits local presence for a malformed identity flag %j', (flag) => {
		const value = flag as unknown as boolean;
		expect(resolveLocalPresence({ presence: 'busy', federated: value })).toBeUndefined();
		expect(resolveLocalPresence({ presence: 'busy', external: value })).toBeUndefined();
	});

	it('returns undefined for missing, null, empty, or invalid runtime values', () => {
		expect(resolveLocalPresence({})).toBeUndefined();
		expect(resolveLocalPresence({ presence: undefined })).toBeUndefined();
		expect(resolveLocalPresence({ presence: null })).toBeUndefined();
		expect(resolveLocalPresence({ presence: '' as unknown as LocalPresence })).toBeUndefined();
		expect(resolveLocalPresence({ presence: 'online' as unknown as LocalPresence })).toBeUndefined();
		expect(resolveLocalPresence({ presence: 'unknown' as unknown as LocalPresence })).toBeUndefined();
		expect(resolveLocalPresence({ presence: 'toString' as unknown as LocalPresence })).toBeUndefined();
	});

	it('LOCAL_PRESENCE_META maps all 5 states to i18n keys, state classes, and distinct glyphs', () => {
		const glyphs = new Set<string>();
		const classes = new Set<string>();
		for (const state of ALL_STATES) {
			const meta = LOCAL_PRESENCE_META[state];
			expect(meta).toBeDefined();
			expect(meta.state).toBe(state);
			expect(meta.i18nKey).toBe(`presence.${state}`);
			expect(meta.className).toBe(`avatar__presence--${state}`);
			glyphs.add(meta.glyph);
			classes.add(meta.className);
		}
		expect(glyphs.size).toBe(5);
		expect(classes.size).toBe(5);
		expect(LOCAL_PRESENCE_META.available.glyph).toBe('check');
		expect(LOCAL_PRESENCE_META.busy.glyph).toBe('busy');
		expect(LOCAL_PRESENCE_META.dnd.glyph).toBe('dnd');
		expect(LOCAL_PRESENCE_META.away.glyph).toBe('away');
		expect(LOCAL_PRESENCE_META.offline.glyph).toBe('offline');
	});
});
