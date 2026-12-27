import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import { defaultSidecarPolicy, type SidecarAdminEntry } from '$lib/admin/sidecarPolicy';
import SidecarPolicyPanel from './SidecarPolicyPanel.svelte';

const approved: SidecarAdminEntry = {
	...defaultSidecarPolicy().entries[0],
	pin: {
		appId: 'pdfcraft',
		upstreamCommitSha: '0123456789abcdef0123456789abcdef01234567',
		sourceArchiveSha256: 'abcdef01'.repeat(8),
	},
	forbiddenDependencies: false,
	qualification: 'Approved',
};

afterEach(() => {
	cleanup();
	setLocale('en');
});

describe('SidecarPolicyPanel', () => {
	it('shows 20 disabled, unchecked switches with accessible reasons by default', async () => {
		const onToggle = vi.fn();
		render(SidecarPolicyPanel, { onToggle });
		expect(screen.getByRole('region', { name: 'Sidecar allowlist' })).toBeInTheDocument();
		expect(screen.getAllByText('Unqualified')).toHaveLength(20);
		expect(screen.getAllByText('No artifact pin')).toHaveLength(20);
		const switches = screen.getAllByRole('switch');
		expect(switches).toHaveLength(20);
		for (const control of switches) {
			expect(control).toBeDisabled();
			expect(control).not.toBeChecked();
			expect(control).toHaveAttribute('aria-checked', 'false');
			expect(control).toHaveAccessibleDescription();
		}
		const pdf = screen.getByRole('switch', { name: 'Enable pdfcraft' });
		expect(pdf).toHaveAccessibleDescription(/needs server approval/);
		await fireEvent.click(pdf);
		expect(pdf).not.toBeChecked();
		expect(onToggle).not.toHaveBeenCalled();
	});

	it('filters by tier and announces the result count', async () => {
		render(SidecarPolicyPanel);
		const filter = screen.getByRole('combobox', { name: 'App tier' });
		for (const [value, count, name] of [
			['CoreOfficeEngine', 4, 'Enable pdfcraft'],
			['ThirdPartySidecar', 15, 'Enable filmcraft'],
			['OperatorDesktopOnly', 1, 'Enable boxcraft'],
			['all', 20, 'Enable wordcraft'],
		] as const) {
			await fireEvent.change(filter, { target: { value } });
			expect(screen.getAllByRole('switch')).toHaveLength(count);
			expect(screen.getByRole('switch', { name })).toBeDisabled();
			expect(screen.getByRole('status')).toHaveTextContent(`Apps shown · ${count}`);
		}
	});

	it.each([
		[{ license: 'MIT' }, 'License blocked', /must declare MIT OR Apache-2\.0/],
		[{ pin: null }, 'Invalid pin', /commit SHA and 64-digit archive SHA-256/],
		[{ forbiddenDependencies: true }, 'Dependency blocked', /cloud, unlicensed/],
		[{ forbiddenDependencies: null }, 'Unqualified', /clean dependency review/],
		[{ qualification: 'BlockedCloudDep' }, 'Dependency blocked', /cloud, unlicensed/],
	] as const)('explains %s and suppresses an inconsistent enabled flag', async (change, badge, reason) => {
		const onToggle = vi.fn();
		const snapshot = { entries: [{ ...approved, ...change, enabled: true }] };
		render(SidecarPolicyPanel, { snapshot, onToggle });
		expect(screen.getByText(badge)).toBeInTheDocument();
		const control = screen.getByRole('switch', { name: 'Enable pdfcraft' });
		expect(control).toBeDisabled();
		expect(control).not.toBeChecked();
		expect(control).toHaveAccessibleDescription(reason);
		await fireEvent.click(control);
		expect(onToggle).not.toHaveBeenCalled();
	});

	it('keeps desktop-only releases off even after artifact approval', () => {
		const desktop: SidecarAdminEntry = {
			...approved,
			appId: 'boxcraft',
			repoName: 'storytold/boxcraft',
			tier: 'OperatorDesktopOnly',
			pin: approved.pin && { ...approved.pin, appId: 'boxcraft' },
		};
		render(SidecarPolicyPanel, { snapshot: { entries: [desktop] } });
		const control = screen.getByRole('switch', { name: 'Enable boxcraft' });
		expect(control).toBeDisabled();
		expect(control).toHaveAccessibleDescription(/cannot run on the server/);
	});

	it('previews a qualified release both ways without changing the host snapshot', async () => {
		const onToggle = vi.fn();
		const snapshot = { entries: [approved] };
		render(SidecarPolicyPanel, { snapshot, onToggle });
		expect(screen.getByText('Approved')).toBeInTheDocument();
		expect(screen.getByText('0123456789ab')).toBeInTheDocument();
		expect(screen.getByText('abcdef01abcd')).toBeInTheDocument();
		const control = screen.getByRole('switch', { name: 'Enable pdfcraft' });
		expect(control).toBeEnabled();
		expect(control).not.toBeChecked();
		expect(onToggle).not.toHaveBeenCalled();
		await fireEvent.click(control);
		expect(control).toBeChecked();
		expect(control).toHaveAttribute('aria-checked', 'true');
		expect(onToggle).toHaveBeenCalledWith({ ...approved, enabled: true });
		expect(snapshot.entries[0].enabled).toBe(false);
		await fireEvent.click(control);
		expect(control).not.toBeChecked();
		expect(onToggle).toHaveBeenLastCalledWith(approved);
	});

	it('retires a preview on reassessment and localizes the new block', async () => {
		const onToggle = vi.fn();
		const { rerender } = render(SidecarPolicyPanel, { snapshot: { entries: [approved] }, onToggle });
		const control = screen.getByRole('switch', { name: 'Enable pdfcraft' });
		await fireEvent.click(control);
		expect(control).toBeChecked();
		await rerender({ snapshot: { entries: [{ ...approved, forbiddenDependencies: true }] }, onToggle });
		expect(control).not.toBeChecked();
		expect(control).toBeDisabled();
		setLocale('zh');
		await tick();
		expect(control).toHaveAccessibleDescription(/云服务/);
		setLocale('de');
		await tick();
		expect(control).toHaveAccessibleName('Aktivieren pdfcraft');
		expect(onToggle).toHaveBeenCalledTimes(1);
	});
});
