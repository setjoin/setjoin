import { cleanup, fireEvent, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { locale } from '$lib/i18n';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { renderAsUser, resetStores } from '$lib/test-utils';
import Page from './+page.svelte';
import { copy } from './copy';
import { example } from './journaling';

const text = copy.en;

async function openPage(permissions = ['compliance.write']) {
	const email = 'admin@example.org';
	await renderAsUser(Page, {}, { isAdmin: true, accountType: 'member', email }, {
		username: email,
		capabilities: {
			'urn:setjoin:params:jmap:mail': { admin: { consoles: ['mail'], permissions } }
		}
	});
	await tick();
}

beforeEach(() => {
	resetStores();
	sessionResolved.set(true);
	locale.set('en');
});

afterEach(() => {
	cleanup();
	resetStores();
	sessionResolved.set(false);
	locale.set('en');
});

describe('journaling policy preview', () => {
	it('requires compliance write access even for a direct visit', async () => {
		await openPage(['mail.pipeline']);
		expect(screen.getByRole('alert')).toHaveTextContent(text.denied);
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it('requires fresh consent before updating the local comparison rule', async () => {
		await openPage();
		const apply = screen.getByRole('button', { name: text.apply });
		const baseline = within(screen.getByRole('region', { name: text.baseline }));
		const mode = screen.getByRole('combobox', { name: text.mode });
		expect(apply).toBeDisabled();
		expect(screen.getByText(text.delivery.failClosed)).toBeVisible();
		await fireEvent.change(mode, { target: { value: 'defer' } });
		expect(screen.getByText(text.delivery.defer)).toBeVisible();
		expect(baseline.getByText(text.modes.failClosed)).toBeVisible();
		expect(apply).toBeDisabled();
		const consent = screen.getByRole('checkbox', { name: text.consent });
		await fireEvent.click(consent);
		expect(apply).toBeEnabled();
		await fireEvent.change(screen.getByLabelText(text.scope), { target: { value: 'global' } });
		expect(consent).not.toBeChecked();
		expect(apply).toBeDisabled();
		await fireEvent.click(consent);
		await fireEvent.click(apply);
		expect(baseline.getByText(text.scopes.global)).toBeVisible();
		expect(baseline.getByText(text.modes.defer)).toBeVisible();
		expect(screen.getByText(text.updated)).toBeVisible();
		expect(screen.queryByRole('checkbox')).toBeNull();
		expect(apply).toBeDisabled();
	});

	it('links duplicate target errors and threshold errors to their fields', async () => {
		await openPage();
		const alternate = screen.getByLabelText(text.alternate);
		await fireEvent.input(alternate, { target: { value: example.target } });
		expect(alternate).toHaveAccessibleDescription(text.duplicate);
		expect(screen.getByText(text.delivery.blocked)).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: text.reset }));
		expect(alternate).toHaveValue(example.alternate);
		await fireEvent.input(screen.getByLabelText(text.depth), { target: { value: example.critical } });
		expect(within(screen.getByRole('region', { name: text.queue })).getByRole('status'))
			.toHaveTextContent(text.level.critical);
		await fireEvent.input(screen.getByLabelText(text.warning), { target: { value: example.critical } });
		for (const label of [text.warning, text.critical]) {
			expect(screen.getByLabelText(label)).toHaveAccessibleDescription(text.limitError);
		}
		expect(screen.getByRole('button', { name: text.apply })).toBeDisabled();
	});

	it('retires the draft and its confirmation across session replacement and revocation', async () => {
		await openPage();
		await fireEvent.input(screen.getByLabelText(text.target), { target: { value: 'test@example.org' } });
		await fireEvent.click(screen.getByRole('checkbox', { name: text.consent }));
		jmapSession.update(session => session && { ...session });
		await tick();
		expect(screen.getByLabelText(text.target)).toHaveValue(example.target);
		expect(screen.queryByRole('checkbox')).toBeNull();
		screen.getByLabelText(text.target).focus();
		jmapSession.set(null);
		await tick();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent(text.denied);
		expect(screen.getByRole('heading', { level: 1 })).toHaveFocus();
	});

	it('switches language in place and uses formal address', async () => {
		await openPage();
		const input = screen.getByLabelText(text.target);
		for (const language of ['zh', 'de'] as const) {
			locale.set(language);
			await tick();
			const labels = copy[language];
			expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(labels.title);
			expect(screen.getByLabelText(labels.target)).toBe(input);
			expect(screen.getByText(labels.intro)).toHaveTextContent(language === 'zh' ? '您' : 'Sie');
		}
	});
});
