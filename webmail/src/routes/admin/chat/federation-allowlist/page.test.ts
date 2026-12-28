import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, expect, it, vi } from 'vitest';
import { locale } from '$lib/i18n';
import Page from './+page.svelte';
import { copy } from './copy';
import { organizations } from './preview';

afterEach(() => {
	cleanup();
	locale.set('en');
	vi.unstubAllGlobals();
});

it('previews both directions, keeps room state across locales and resets without network access', async () => {
	const request = vi.fn();
	vi.stubGlobal('fetch', request);
	locale.set('en');
	render(Page);
	const labels = copy.en;
	const { hub, member } = organizations;
	const master = screen.getByRole('switch', { name: labels.enable });
	expect(master).not.toBeChecked();
	expect(screen.getByText(labels.trust.off)).toBeVisible();
	expect(screen.getAllByText(labels.blocked)).toHaveLength(2);

	await fireEvent.click(master);
	await fireEvent.click(screen.getByRole('switch', { name: labels.allow(member.domain) }));
	expect(screen.getByText(labels.trust.pending)).toBeVisible();
	await fireEvent.click(screen.getByRole('switch', { name: labels.allow(hub.domain) }));
	const memberAnchor = screen.getByRole('combobox', { name: labels.anchor(member.domain) });
	const hubAnchor = screen.getByRole('combobox', { name: labels.anchor(hub.domain) });
	await fireEvent.change(memberAnchor, { target: { value: hub.fingerprint } });
	await fireEvent.change(hubAnchor, { target: { value: hub.fingerprint } });
	expect(memberAnchor).toHaveAttribute('aria-invalid', 'true');
	expect(screen.getByText(labels.trust.untrusted)).toBeVisible();
	await fireEvent.change(memberAnchor, { target: { value: member.fingerprint } });
	expect(screen.getByText(labels.trust.ready)).toBeVisible();
	expect(screen.getAllByText(labels.allowed)).toHaveLength(2);

	await fireEvent.click(screen.getByRole('radio', { name: labels.state.parked }));
	expect(screen.getByText(labels.banner.parked)).toBeVisible();
	expect(screen.getByText(labels.send).parentElement).toHaveTextContent(labels.allowed);
	expect(screen.getByText(labels.receive).parentElement).toHaveTextContent(labels.blocked);
	await fireEvent.click(screen.getByRole('radio', { name: labels.state.revoked }));
	expect(screen.queryByText(labels.banner.parked)).toBeNull();
	for (const language of ['en', 'zh', 'de'] as const) {
		locale.set(language);
		await tick();
		const words = copy[language];
		expect(screen.getByRole('heading', { level: 1, name: words.title }).closest('[lang]'))
			.toHaveAttribute('lang', language);
		expect(screen.getByText(words.banner.revoked)).toBeVisible();
		expect(screen.getAllByText(words.blocked)).toHaveLength(2);
		expect(screen.getByText(words.trust.ready)).toBeVisible();
	}

	await fireEvent.click(screen.getByRole('button', { name: copy.de.reset }));
	for (const control of screen.getAllByRole('switch')) expect(control).not.toBeChecked();
	expect(memberAnchor).toHaveValue('');
	expect(hubAnchor).toHaveValue('');
	expect(screen.getByRole('radio', { name: copy.de.state.active })).toBeChecked();
	expect(request).not.toHaveBeenCalled();
});
