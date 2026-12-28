import { cleanup, fireEvent, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import { authGeneration } from '$lib/stores/auth';
import { jmapSession } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import { copy } from './copy';

function openPage(permissions = ['backup.read']) {
	return renderAsUser(Page, {}, { isAdmin: true }, {
		capabilities: {
			'urn:setjoin:params:jmap:mail': { admin: { consoles: ['system'], permissions } }
		}
	});
}

async function enter(label: string, value: string) {
	await fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

afterEach(() => {
	cleanup();
	vi.useRealTimers();
	resetStores();
	authGeneration.set(0);
	setLocale('en');
});

describe('recovery status review', () => {
	it('withholds all evidence fields without backup.read', async () => {
		await openPage(['system.config']);
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.access);
		expect(screen.queryAllByRole('textbox')).toHaveLength(0);
	});

	it('changes the warning at expiry without promoting a backup to restore proof', async () => {
		vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
		vi.setSystemTime(Date.parse('2026-03-02T11:59:59Z'));
		await openPage();
		await enter(copy.en.pointInput, JSON.stringify({
			status: 'verified',
			recoverySetId: '11111111-1111-4111-8111-111111111111',
			manifestDigest: 'a'.repeat(64),
			createdAt: '2026-03-01T12:00:00Z',
			expiresAt: '2026-03-02T12:00:00Z',
			fresh: true
		}));
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(copy.en.point.created);
		expect(status).toHaveTextContent(copy.en.restore.unproven);
		await vi.advanceTimersByTimeAsync(1000);
		await tick();
		expect(status).toHaveTextContent(copy.en.upgrade.stale);
		expect(status).toHaveTextContent(copy.en.point.stale);
		expect(status).not.toHaveTextContent(copy.en.restore.proven);
	});

	it('keeps snapshots separate through locale changes and discards entries on session changes', async () => {
		await openPage();
		await enter(copy.en.provider, 'Proxmox');
		await enter(copy.en.snapshotId, 'snapshot-a');
		for (const locale of ['en', 'zh', 'de'] as const) {
			setLocale(locale);
			await tick();
			const labels = copy[locale];
			expect(screen.getByRole('region', { name: labels.title })).toHaveAttribute('lang', locale);
			const status = screen.getByRole('status');
			expect(status).toHaveTextContent(labels.snapshot.attestationOnly);
			expect(status).toHaveTextContent(labels.upgrade.missing);
			expect(status).toHaveTextContent(labels.restore.unproven);
		}
		authGeneration.update(value => value + 1);
		await tick();
		expect(screen.getByLabelText(copy.de.snapshotId)).toHaveValue('');
		await enter(copy.de.provider, 'Proxmox');
		jmapSession.update(session => session);
		await tick();
		expect(screen.getByLabelText(copy.de.provider)).toHaveValue('');
	});
});
