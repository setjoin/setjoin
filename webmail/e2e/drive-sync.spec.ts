import { expect, test } from './fixtures/test';

test('Drive resumes bounded journal and folder pages at the authenticated gateway @user', async ({ page }) => {
	const created = await page.request.post('/api/drive/spaces', {
		data: { name: `W1 paged Drive ${crypto.randomUUID()}`, classification: 'regular' }
	});
	expect(created.status()).toBe(201);
	const space = (await created.json()).id;
	const tree = `/api/drive/spaces/${space}/tree?limit=1&maxBytes=4096`;
	const before = await page.request.get(tree);
	expect(before.ok()).toBe(true);
	let cursor = Number((await before.json()).head);
	expect(Number.isSafeInteger(cursor)).toBe(true);

	const ids: number[] = [];
	try {
		for (const name of ['First', 'Second']) {
			const folder = await page.request.post('/api/drive/nodes', {
				data: { spaceId: space, parentId: null, kind: 'folder', name }
			});
			expect(folder.status()).toBe(201);
			ids.push(Number((await folder.json()).id));
		}
		const first = await page.request.get(tree);
		const second = await page.request.get(tree + '&offset=1');
		expect(first.ok() && second.ok()).toBe(true);
		const a = await first.json();
		const b = await second.json();
		expect(a.nodes).toHaveLength(1);
		expect(b.nodes).toHaveLength(1);
		expect(a.hasMore).toBe(true);
		expect(b.head).toBe(a.head);
		expect([Number(a.nodes[0].id), Number(b.nodes[0].id)].sort()).toEqual([...ids].sort());

		const observed: number[] = [];
		while (cursor < Number(a.head)) {
			const res = await page.request.get(`/api/drive/changes?space=${space}&since=${cursor}&limit=1&maxBytes=4096`);
			expect(res.status()).toBe(200);
			expect((await res.body()).length).toBeLessThanOrEqual(4096);
			const delta = await res.json();
			expect(delta.changed.length).toBeLessThanOrEqual(1);
			observed.push(...delta.changed.map((row: { nodeId: string }) => Number(row.nodeId)));
			const next = Number(delta.newState);
			expect(next).toBeGreaterThan(cursor);
			expect(next).toBeLessThanOrEqual(Number(a.head));
			if (next < Number(a.head)) expect(delta.hasMore).toBe(true);
			cursor = next;
		}
		expect(observed).toEqual(expect.arrayContaining(ids));
	} finally {
		for (const id of ids) {
			expect((await page.request.post(`/api/drive/nodes/${id}/trash`)).ok()).toBe(true);
			expect((await page.request.delete(`/api/drive/nodes/${id}`)).ok()).toBe(true);
		}
	}
});
