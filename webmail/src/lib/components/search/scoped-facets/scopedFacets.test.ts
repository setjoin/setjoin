import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it } from 'vitest';
import { setLocale } from '$lib/i18n';
import ScopedFacets from './ScopedFacets.svelte';
import { copy } from './copy';
import {
	projectScopedFacets,
	type SearchAclSnapshot,
	type SearchGrant,
	type SearchHit,
	type SearchPage,
} from './scopedFacets';

const scopeKey = 'search-a';
const file: SearchHit = {
	kind: 'file', id: 'drive-item', version: 'v2', title: 'Agenda', snippet: 'Discussion topics',
};
const transcript: SearchHit = {
	kind: 'transcript', id: 'meeting-item', version: 'v1', title: 'Weekly review', snippet: 'Budget',
};
const hidden: SearchHit = {
	kind: 'recording', id: 'hidden-id', version: 'v1', title: 'Hidden title', snippet: 'Hidden excerpt',
};
const page: SearchPage = { scopeKey, hits: [transcript, hidden, file] };

function grant({ kind, id, version }: SearchHit): SearchGrant {
	return { kind, id, version, canReadTitle: true, canReadSnippet: true };
}

const acl: SearchAclSnapshot = {
	scopeKey, canSearch: true,
	grants: [
		grant(file),
		{ ...grant(transcript), canReadSnippet: false },
		{ ...grant(hidden), canReadTitle: false },
	],
};
const empty = { rows: [], facets: [] };

function inheritField<T extends object>(record: T, field: keyof T): T {
	const fixture = { ...record };
	Reflect.deleteProperty(fixture, field);
	Object.setPrototypeOf(fixture, { [field]: record[field] });
	return fixture;
}

describe('projectScopedFacets', () => {
	it('counts only visible unique rows and keeps authorized search rank', () => {
		const mixed = { scopeKey, total: 999, hits: [...page.hits, file, { ...file, id: 'unlisted' }] };
		expect(projectScopedFacets(scopeKey, mixed, acl)).toStrictEqual({
			rows: [
				{ key: 'transcript:meeting-item', kind: 'transcript', title: 'Weekly review' },
				{ key: 'file:drive-item', kind: 'file', title: 'Agenda', snippet: 'Discussion topics' },
			],
			facets: [{ kind: 'file', count: 1 }, { kind: 'transcript', count: 1 }],
		});
	});

	it('never reads denied text, even to determine whether to include a facet', () => {
		const denied = {
			...hidden,
			get title(): never { throw new Error('Read denied title'); },
			get snippet(): never { throw new Error('Read denied snippet'); },
		};
		const metadata = {
			...transcript,
			get snippet(): never { throw new Error('Read denied preview'); },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [denied, metadata] }, acl)).toStrictEqual({
			rows: [{ key: 'transcript:meeting-item', kind: 'transcript', title: 'Weekly review' }],
			facets: [{ kind: 'transcript', count: 1 }],
		});
	});

	it('sorts by descending visible counts then kind regardless of input order', () => {
		const folder: SearchHit = { ...file, kind: 'folder', title: 'Projects' };
		const hits = [transcript, folder, file, { ...transcript, id: 'second' }];
		const grants = hits.map(grant);
		for (const order of [hits, [...hits].reverse()]) {
			const result = projectScopedFacets(scopeKey, { scopeKey, hits: order }, { ...acl, grants });
			expect(result.facets).toStrictEqual([
				{ kind: 'transcript', count: 2 }, { kind: 'file', count: 1 }, { kind: 'folder', count: 1 },
			]);
			expect(result.rows.find((row) => row.kind === 'folder')).toStrictEqual({
				key: 'folder:drive-item', kind: 'folder', title: 'Projects',
			});
		}
	});

	it('requires an explicit search decision for the active scope and matching page', () => {
		expect(projectScopedFacets(scopeKey, page)).toStrictEqual(empty);
		expect(projectScopedFacets(scopeKey, page, null)).toStrictEqual(empty);
		expect(projectScopedFacets(scopeKey, page, { ...acl, canSearch: false })).toStrictEqual(empty);
		expect(projectScopedFacets('other', page, acl)).toStrictEqual(empty);
		expect(projectScopedFacets(scopeKey, page, { ...acl, scopeKey: 'old' })).toStrictEqual(empty);
		expect(projectScopedFacets(scopeKey, { ...page, scopeKey: 'old' }, acl)).toStrictEqual(empty);
		expect(projectScopedFacets('', { ...page, scopeKey: '' }, { ...acl, scopeKey: '' })).toStrictEqual(empty);
	});

	it('rejects ambiguous, stale, missing and wrong-kind decisions', () => {
		const allow = grant(file);
		const deny = { ...allow, canReadTitle: false };
		for (const grants of [
			[], [allow, deny], [deny, allow], [{ ...allow, version: 'v1' }], [{ ...allow, id: 'other' }],
			[{ ...allow, kind: 'folder' as const }],
		]) {
			expect(projectScopedFacets(scopeKey, page, { ...acl, grants })).toStrictEqual(empty);
		}
	});

	it('fails closed when a permission getter replaces a denial in either direction', () => {
		const deny = { ...grant(file), canReadTitle: false };
		const other = { ...grant(file), id: 'other' };
		for (const [before, after] of [[deny, other], [other, deny]] as const) {
			const grants: SearchGrant[] = [
				{ ...grant(file), get canReadTitle() { grants[1] = after; return true; } },
				before,
			];
			expect(projectScopedFacets(scopeKey, page, { ...acl, grants })).toStrictEqual(empty);
		}
	});

	it('rejects a denial retargeted in place during permission evaluation in either grant order', () => {
		const hit = { ...file, get title(): never { throw new Error('Read disputed title'); } };
		for (const [before, after] of [[file.id, 'other'], ['other', file.id]] as const) {
			for (const denialFirst of [true, false]) {
				const deny = { ...grant(file), id: before, canReadTitle: false };
				const allow = {
					...grant(file),
					get canReadTitle() { deny.id = after; return true; },
				};
				const grants = denialFirst ? [deny, allow] : [allow, deny];
				expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, { ...acl, grants })).toStrictEqual(empty);
			}
		}
	});

	it('rejects an in-place hit replacement during permission evaluation before reading its title', () => {
		const hits = [file];
		const decision = {
			...grant(file),
			get canReadTitle() {
				hits[0] = { ...file, get title(): never { throw new Error('Read replacement title'); } };
				return true;
			},
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits }, {
			...acl, grants: [decision],
		})).toStrictEqual(empty);
	});

	it('does not read a title if the hit version changes after the initial match', () => {
		let version = file.version;
		const hit = {
			...file,
			get version() {
				const matched = version;
				version = 'v3';
				return matched;
			},
			get title(): never { throw new Error('Read stale title'); },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, acl)).toStrictEqual(empty);
	});

	it('does not read a title if checking its version replaces the grant with a denial', () => {
		const grants = [grant(file)];
		const hit = {
			...file,
			get version() {
				grants[0] = { ...grant(file), canReadTitle: false };
				return file.version;
			},
			get title(): never { throw new Error('Read revoked title'); },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, { ...acl, grants })).toStrictEqual(empty);
	});

	it('does not read a title if checking its version retargets another denial to the hit', () => {
		const deny = { ...grant(file), id: 'other', canReadTitle: false };
		const hit = {
			...file,
			get version() { deny.id = file.id; return file.version; },
			get title(): never { throw new Error('Read disputed title'); },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, {
			...acl, grants: [grant(file), deny],
		})).toStrictEqual(empty);
	});

	it('rejects in-place grant changes during version matching before reading the title', () => {
		for (const change of [{ canReadTitle: false }, { id: 'other' }, { version: 'v3' }]) {
			const decision = { ...grant(file) };
			const hit = {
				...file,
				get version() { Object.assign(decision, change); return file.version; },
				get title(): never { throw new Error('Read stale title'); },
			};
			expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, {
				...acl, grants: [decision],
			})).toStrictEqual(empty);
		}
	});

	it('does not read a preview after its title revokes preview access in place', () => {
		const decision = { ...grant(file) };
		const hit = {
			...file,
			get title() { decision.canReadSnippet = false; return file.title; },
			get snippet(): never { throw new Error('Read revoked preview'); },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, {
			...acl, grants: [decision],
		})).toStrictEqual(empty);
	});

	it('does not read a preview if the title replaces another grant with a conflicting denial', () => {
		const grants = [grant(file), grant(transcript)];
		const hit = {
			...file,
			get title() { grants[1] = { ...grant(file), canReadTitle: false }; return file.title; },
			get snippet(): never { throw new Error('Read disputed preview'); },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, { ...acl, grants })).toStrictEqual(empty);
	});

	it('does not read a preview if the title changes the hit identity in place', () => {
		for (const change of [{ id: 'other' }, { kind: 'folder' }, { version: 'v3' }]) {
			const hit = {
				...file,
				get title() { Object.assign(this, change); return file.title; },
				get snippet(): never { throw new Error('Read mismatched preview'); },
			};
			expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, acl)).toStrictEqual(empty);
		}
	});

	it('discards a title-only result if reading the title changes the hit version', () => {
		const hit = {
			...transcript,
			get title() { this.version = 'v2'; return 'Updated title'; },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, acl)).toStrictEqual(empty);
	});

	it('discards rows and facets if the last preview changes an earlier hit version', () => {
		const earlier = { ...transcript };
		const hit = {
			...file,
			get snippet() { earlier.version = 'v2'; return 'Last preview'; },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [earlier, hit] }, acl)).toStrictEqual(empty);
	});

	it('discards rows and facets if the last preview revokes an earlier grant in place', () => {
		const earlier = { ...grant(transcript) };
		const hit = {
			...file,
			get snippet() { earlier.canReadTitle = false; return 'Last preview'; },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [transcript, hit] }, {
			...acl, grants: [earlier, grant(file)],
		})).toStrictEqual(empty);
	});

	it('discards rows and facets if the last preview retargets a denial to an earlier hit', () => {
		const deny = { ...grant(transcript), id: 'other', canReadTitle: false };
		const hit = {
			...file,
			get snippet() { deny.id = transcript.id; return 'Last preview'; },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [transcript, hit] }, {
			...acl, grants: [grant(transcript), grant(file), deny],
		})).toStrictEqual(empty);
	});

	it('stops before the preview and discards earlier rows if the title revokes search', () => {
		const snapshot = { ...acl };
		const hit = {
			...file,
			get title() { snapshot.canSearch = false; return file.title; },
			get snippet(): never { throw new Error('Read revoked preview'); },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [transcript, hit] }, snapshot)).toStrictEqual(empty);
	});

	it('discards all rows and counts if the page changes scope during the last preview', () => {
		const response = { scopeKey, hits: [transcript, file] };
		response.hits[1] = {
			...file,
			get snippet() { response.scopeKey = 'other'; return 'Stale preview'; },
		};
		expect(projectScopedFacets(scopeKey, response, acl)).toStrictEqual(empty);
	});

	it.each([
		{ field: 'grants', aclChange: { grants: [{ ...grant(file), canReadTitle: false }] }, pageChange: {} },
		{ field: 'search permission', aclChange: { canSearch: false }, pageChange: {} },
		{ field: 'ACL scope', aclChange: { scopeKey: 'other' }, pageChange: {} },
		{ field: 'page scope', aclChange: {}, pageChange: { scopeKey: 'other' } },
		{ field: 'hits', aclChange: {}, pageChange: { hits: [] } },
	])('does not read titles if $field changes during permission evaluation', ({ aclChange, pageChange }) => {
		const hit = { ...file, get title(): never { throw new Error('Read revoked title'); } };
		const response = { scopeKey, hits: [hit] };
		const snapshot = { ...acl, grants: [grant(file)] };
		snapshot.grants[0] = {
			...grant(file),
			get canReadTitle() {
				Object.assign(snapshot, aclChange);
				Object.assign(response, pageChange);
				return true;
			},
		};
		expect(projectScopedFacets(scopeKey, response, snapshot)).toStrictEqual(empty);
	});

	it('fails closed when reading an identity removes or adds a denial', () => {
		const deny = { ...grant(file), canReadTitle: false };
		for (const hasDenial of [true, false]) {
			const grants: SearchGrant[] = [{
				...grant(file),
				get id() {
					if (hasDenial) grants.pop();
					else grants.push(deny);
					return file.id;
				},
			}];
			if (hasDenial) grants.push(deny);
			expect(projectScopedFacets(scopeKey, page, { ...acl, grants })).toStrictEqual(empty);
		}
	});

	it('cannot match a stale hit by rereading the grant version', () => {
		let reads = 0;
		const current = {
			...grant(file),
			get version() { return ++reads === 1 ? 'v3' : file.version; },
		};
		expect(projectScopedFacets(scopeKey, page, { ...acl, grants: [current] })).toStrictEqual(empty);
	});

	it('checks every hit for an item against a single grant version', () => {
		const mixed = { scopeKey, hits: [{ ...file, version: 'v1' }, file] };
		let reads = 0;
		const current = {
			...grant(file),
			get version() { return ++reads === 1 ? 'v3' : file.version; },
		};
		expect(projectScopedFacets(scopeKey, mixed, { ...acl, grants: [current] })).toStrictEqual(empty);
		expect(reads).toBe(1);
		expect(projectScopedFacets(scopeKey, mixed, acl)).toStrictEqual({
			rows: [{ key: 'file:drive-item', kind: 'file', title: 'Agenda', snippet: 'Discussion topics' }],
			facets: [{ kind: 'file', count: 1 }],
		});
	});

	it('keeps the original preview decision while reading the title', () => {
		const decision = { ...grant(file), canReadSnippet: false };
		const hit = {
			...file,
			get title() { decision.canReadSnippet = true; return file.title; },
			get snippet(): never { throw new Error('Read denied preview'); },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, {
			...acl, grants: [decision],
		})).toStrictEqual({
			rows: [{ key: 'file:drive-item', kind: 'file', title: 'Agenda' }],
			facets: [{ kind: 'file', count: 1 }],
		});
	});

	it('uses the authorized folder kind for preview suppression, rows and counts', () => {
		const folder: SearchHit = { ...file, kind: 'folder' };
		let kind = folder.kind;
		const hit: SearchHit = {
			...folder,
			get kind() { return kind; },
			get title() { kind = file.kind; return folder.title; },
			get snippet(): never { throw new Error('Read folder preview'); },
		};
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, {
			...acl, grants: [grant(folder)],
		})).toStrictEqual({
			rows: [{ key: 'folder:drive-item', kind: 'folder', title: 'Agenda' }],
			facets: [{ kind: 'folder', count: 1 }],
		});
	});

	it('fails closed on malformed snapshots and non-boolean permissions', () => {
		const malformed: readonly unknown[] = [
			{}, Object.create(acl), { ...acl, grants: null }, { ...acl, canSearch: 'true' },
			inheritField(acl, 'scopeKey'), inheritField(acl, 'grants'),
			{ ...acl, grants: [Object.create(grant(file))] },
			{ ...acl, grants: [null, { ...grant(file), canReadTitle: 1 }] },
		];
		for (const snapshot of malformed) {
			expect(projectScopedFacets(scopeKey, page, snapshot as SearchAclSnapshot)).toStrictEqual(empty);
		}
	});

	it('returns no rows or counts for missing pages and inherited page fields', () => {
		const malformed: readonly unknown[] = [
			null, undefined, inheritField(page, 'scopeKey'), inheritField(page, 'hits'),
		];
		for (const response of malformed) {
			expect(projectScopedFacets(scopeKey, response as SearchPage, acl)).toStrictEqual(empty);
		}
	});

	it('rejects grants and hits inherited through sparse array slots', () => {
		const grants = new Array<SearchGrant>(1);
		const hits = new Array<SearchHit>(1);
		Object.setPrototypeOf(grants, [grant(file)]);
		Object.setPrototypeOf(hits, [file]);
		expect(projectScopedFacets(scopeKey, page, { ...acl, grants })).toStrictEqual(empty);
		expect(projectScopedFacets(scopeKey, { scopeKey, hits }, acl)).toStrictEqual(empty);
	});

	it('requires explicit item identity on both the hit and its grant', () => {
		const allow = grant(file);
		for (const field of ['kind', 'id', 'version'] as const) {
			const inherited = inheritField(allow, field);
			const hit = inheritField(file, field);
			expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, acl)).toStrictEqual(empty);
			for (const grants of [[inherited], [allow, inherited], [inherited, allow]]) {
				expect(projectScopedFacets(scopeKey, page, { ...acl, grants })).toStrictEqual(empty);
			}
		}
	});

	it('rejects an inherited hit id exposed while reading the kind', () => {
		const hit = {
			...file, id: 'unlisted',
			get kind() { Reflect.deleteProperty(this, 'id'); return file.kind; },
			get title(): never { throw new Error('Read unlisted title'); },
		};
		Object.setPrototypeOf(hit, { id: file.id });
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [hit] }, acl)).toStrictEqual(empty);
	});

	it('rejects an inherited grant id even if its getter installs an own id', () => {
		const decision = grant(file);
		Reflect.deleteProperty(decision, 'id');
		Object.setPrototypeOf(decision, {
			get id() {
				Object.defineProperty(decision, 'id', { value: 'other' });
				return file.id;
			},
		});
		expect(projectScopedFacets(scopeKey, page, { ...acl, grants: [decision] })).toStrictEqual(empty);
	});

	it('omits inherited titles and previews even when the matching grant allows both', () => {
		const missingTitle = inheritField(file, 'title');
		const missingPreview = inheritField(file, 'snippet');
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [missingTitle] }, acl)).toStrictEqual(empty);
		expect(projectScopedFacets(scopeKey, { scopeKey, hits: [missingPreview] }, acl)).toStrictEqual({
			rows: [{ key: 'file:drive-item', kind: 'file', title: 'Agenda' }],
			facets: [{ kind: 'file', count: 1 }],
		});
	});
});

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('ScopedFacets', () => {
	it('renders the same DOM for no matches, denied hits, search denial and absent ACLs', async () => {
		const { container, rerender } = render(ScopedFacets, {
			scopeKey, page: { scopeKey, hits: [] }, acl,
		});
		const baseline = container.innerHTML;
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.empty);
		expect(screen.queryByRole('group')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		for (const snapshot of [{ ...acl, grants: [] }, { ...acl, canSearch: false }, null]) {
			await rerender({ page, acl: snapshot });
			expect(container.innerHTML).toBe(baseline);
		}
	});

	it('filters visible rows, resets to all and removes previous content on revocation', async () => {
		const { container, rerender } = render(ScopedFacets, { scopeKey, page, acl });
		expect(screen.getByRole('group', { name: 'Filter by type' })).toBeInTheDocument();
		expect(screen.getAllByRole('button').map((button) => button.textContent?.trim()))
			.toStrictEqual(['All (2)', 'Files (1)', 'Transcripts (1)']);
		expect(container.innerHTML).not.toMatch(/hidden|budget|recordings|meeting-item|drive-item/i);
		const status = screen.getByRole('status');
		await fireEvent.click(screen.getByRole('button', { name: 'Files (1)' }));
		expect(screen.getByRole('button', { pressed: true })).toHaveTextContent('Files (1)');
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(screen.getByText('Discussion topics')).toBeInTheDocument();
		expect(status).toHaveTextContent('Showing 1 result');
		await fireEvent.click(screen.getByRole('button', { name: 'All (2)' }));
		expect(screen.getAllByRole('listitem')).toHaveLength(2);
		await rerender({ acl: { ...acl, grants: [{ ...grant(file), canReadSnippet: false }] } });
		expect(screen.getByText('Agenda')).toBeInTheDocument();
		expect(container.innerHTML).not.toMatch(/discussion topics|weekly review|transcripts/i);
		await rerender({ acl: null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(copy.en.empty);
		expect(container.innerHTML).not.toMatch(/agenda|files|\(1\)/i);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('renders permitted text literally and clears it when the viewer changes', async () => {
		const title = '<em>Agenda</em>';
		const snippet = '<mark>Discussion</mark>';
		const { container, rerender } = render(ScopedFacets, {
			scopeKey, page: { scopeKey, hits: [{ ...file, title, snippet }] }, acl,
		});
		expect(screen.getByText(title)).toBeInTheDocument();
		expect(screen.getByText(snippet)).toBeInTheDocument();
		expect(container.querySelector('em, mark')).toBeNull();
		await rerender({ scopeKey: 'next-viewer' });
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.empty);
		expect(container.innerHTML).not.toMatch(/agenda|discussion/i);
	});

	it('keeps the active filter and localizes labels and neutral guidance on live locale changes', async () => {
		const { rerender } = render(ScopedFacets, { scopeKey, page, acl });
		await fireEvent.click(screen.getByRole('button', { name: 'Files (1)' }));
		for (const language of ['zh', 'de', 'en'] as const) {
			setLocale(language);
			await tick();
			const labels = copy[language];
			expect(screen.getByRole('region', { name: labels.heading })).toHaveAttribute('lang', language);
			expect(screen.getByRole('button', { pressed: true })).toHaveTextContent(labels.kinds.file);
			expect(screen.getByRole('status')).toHaveTextContent(labels.shown('1'));
		}
		await rerender({ acl: null });
		setLocale('zh');
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('您');
		setLocale('de');
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent(/\bSie\b/);
	});
});
