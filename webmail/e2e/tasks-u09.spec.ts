import { test, expect } from './fixtures/test';
import { jmapCalls, teamPage } from './fixtures/team-actions';

test.describe('Tasks keyboard circuit #988 @admin', () => {
	test.use({ storageState: { cookies: [], origins: [] }, serviceWorkers: 'block', reducedMotion: 'reduce', timezoneId: 'UTC' });

	test('U09-01/02 edits and completes the middle row with forced colors and touch targets', async ({ page, baseURL }) => {
		await page.setViewportSize({ width: 740, height: 900 });
		await page.emulateMedia({ forcedColors: 'active' });
		const rows = ['First', '核对周报', 'Next'].map((title, i) => ({
			id: String(i + 1), title, status: 'needs-action', priority: 1, sortOrder: i,
			dueAt: '2024-06-15T10:00', reminderAt: '2024-06-15T09:00',
		}));
		const writes: unknown[] = [];
		await teamPage(page, baseURL, 'tasks', async (method, path, body) => {
			if (method !== 'POST' || path !== '/jmap') return null;
			const methodResponses = jmapCalls(body).map(([name, args, id]) => {
				const accountId = '71';
				if (name === 'TaskList/get') return [name, { lists: [] }, id];
				expect(args.accountId).toBe(accountId);
				if (name === 'Task/query') {
					const status = (args.filter as { status?: string }).status;
					const ids = rows.filter(row => !status || row.status === status).map(row => row.id);
					return [name, { accountId, ids, total: ids.length, position: 0, queryState: '1' }, id];
				}
				if (name === 'Task/get') {
					const ids = args.ids as string[];
					return [name, { accountId, list: rows.filter(row => ids.includes(row.id)), state: '1', notFound: [] }, id];
				}
				if (name !== 'Task/set') throw new Error('Unexpected method ' + name);
				const patch = (args.update as Record<string, unknown>)['2'];
				writes.push(patch);
				Object.assign(rows[1], patch);
				return [name, { accountId, updated: [2] }, id];
			});
			return { json: { methodResponses, sessionState: '1' } };
		});

		await page.getByRole('button', { name: 'List view' }).press('Enter');
		await page.getByRole('combobox', { name: 'Filter by status' }).selectOption('needs-action');
		const check = page.getByRole('checkbox', { name: 'Mark task done — 核对周报' });
		const edit = page.getByRole('button', { name: 'Edit task — 核对周报' });
		const open = page.getByRole('button', { name: 'View task — 核对周报' });
		await page.getByRole('region', { name: 'Task list' }).focus();
		for (let i = 0; i < 5; i++) await page.keyboard.press('Tab');
		await expect(check).toBeFocused();
		await page.keyboard.press('Tab');
		await expect(open).toBeFocused();
		await expect(open).toHaveAccessibleDescription(/To Do.*Due date.*10:00.*Reminder.*09:00/);
		await page.keyboard.press('Tab');
		await expect(edit).toBeFocused();
		await page.keyboard.press('Enter');
		const dialog = page.getByRole('dialog', { name: 'Edit task' });
		await expect(dialog).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(edit).toBeFocused();
		await expect(edit).toHaveCSS('outline-style', 'solid');
		for (const target of [edit, open, check.locator('..')]) {
			const box = await target.boundingBox();
			expect(box?.width).toBeGreaterThanOrEqual(44);
			expect(box?.height).toBeGreaterThanOrEqual(44);
		}
		await page.keyboard.press('Enter');
		const due = dialog.getByLabel('Due date');
		await expect(due).toHaveValue('2024-06-15T10:00');
		await due.press('Backspace');
		await expect(due).toHaveAttribute('aria-invalid', 'true');
		const save = dialog.getByRole('button', { name: 'Save' });
		await save.press('Enter');
		await expect(due).toBeFocused();
		await expect(due).toHaveAccessibleDescription('Enter a valid date and time.');
		expect(writes).toEqual([]);
		await due.fill('2024-06-15T11:00');
		await save.press('Enter');
		await expect(edit).toBeFocused();
		expect(writes).toEqual([expect.objectContaining({
			status: 'needs-action', dueAt: '2024-06-15T11:00:00.000Z', reminderAt: '2024-06-15T09:00',
		})]);
		await expect(open).toHaveAccessibleDescription(/To Do.*Due date.*11:00.*Reminder.*09:00/);
		await page.keyboard.press('Shift+Tab');
		await page.keyboard.press('Shift+Tab');
		await expect(check).toBeFocused();
		await check.evaluate(input => {
			input.addEventListener('blur', event => {
				const target = (event as FocusEvent).relatedTarget;
				document.body.dataset.focusSuccessor = target instanceof HTMLElement
					? target.closest<HTMLElement>('[data-task-id]')?.dataset.taskId : '';
			}, { once: true });
		});
		await page.keyboard.press('Space');
		await expect(check).toHaveCount(0);
		await expect(page.getByRole('checkbox', { name: 'Mark task done — Next' })).toBeFocused();
		await expect(page.locator('body')).toHaveAttribute('data-focus-successor', '3');
		await expect(page.getByRole('status').filter({ hasText: '核对周报 — Done' })).toHaveCount(1);
		expect(writes[1]).toEqual({ status: 'completed' });
	});
});
