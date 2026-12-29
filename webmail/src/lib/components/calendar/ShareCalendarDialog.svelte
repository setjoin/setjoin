<svelte:options runes={true} />

<script lang="ts">
	import { onDestroy } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Dialog, Button, Input, Select, Spinner, showToast } from '$lib/components/ui';
	import { locale, t } from '$lib/i18n';
	import { isEmail } from '$lib/validation';
	import { loadShares, shareCalendar, revokeShare } from '$lib/stores/calendar';
	import type { CalendarShare, CalendarShareLevel } from '$lib/types/jmap';
	import {
		getSharingOverview,
		setMyDefault,
		type SharingAudience,
		type SharingDefault,
		type SharingLevel
	} from '$lib/api/sharing';
	import { directoryTree, setDirectoryAccountId, type DirectoryNode } from '$lib/stores/directory';
	import LevelSegment from '$lib/components/LevelSegment.svelte';
	import { parseError } from '$lib/errors';

	let {
		open = false,
		calendarId,
		calendarName = '',
		onClose
	}: {
		open?: boolean;
		calendarId: string;
		calendarName?: string;
		onClose: () => void;
	} = $props();

	let shares = $state<CalendarShare[]>([]);
	let loading = $state(false);
	let newEmail = $state('');
	let newLevel = $state<CalendarShareLevel>('read');
	let busy = $state(false);
	let loadFailed = $state(false);
	let writeFailed = $state(false);
	let invalidEmail = $state(false);
	const validateEmail = isEmail();

	// ── Default visibility (§6-A) — hidden when sharing.defaults is OFF (D11) ──
	let defaultsEnabled = $state(false);
	let myDefault = $state<SharingDefault | null>(null); // ponytail: edits the first user-scope row; one-rule UX
	let inherited = $state<SharingDefault[]>([]);
	let defAudience = $state<SharingAudience>('everyone');
	let defLevel = $state<SharingLevel>('none');
	let defDeptId = $state('');
	let departments = $state<DirectoryNode[] | null>(null);
	let defSaving = $state(false);
	let defError = $state('');

	// Each opening owns its requests, even when reopening the same calendar.
	let session: { id: string } | undefined;
	onDestroy(() => { session = undefined; });
	$effect.pre(() => {
		const id = open ? calendarId : '';
		const prevKey = session?.id ?? '';
		if (id === prevKey) return;
		session = undefined;
		shares = [];
		newEmail = '';
		newLevel = 'read';
		busy = false;
		loading = false;
		loadFailed = false;
		writeFailed = false;
		invalidEmail = false;
		defaultsEnabled = false;
		defSaving = false;
		defError = '';
		departments = null;
		if (!id) return;
		const current = { id };
		session = current;
		void refresh(current);
		void loadDefaults(current);
	});

	async function refresh(current: { id: string }) {
		loading = true;
		loadFailed = false;
		try {
			const grants = await loadShares(current.id);
			if (session !== current) return;
			const recipients = new SvelteSet<string>();
			if (!Array.isArray(grants) || grants.some(grant => {
				if (typeof grant?.userEmail !== 'string' || !grant.userEmail.trim() ||
					typeof grant.level !== 'string' || !grant.level.trim()) return true;
				const key = grant.userEmail.trim().toLowerCase();
				if (recipients.has(key)) return true;
				recipients.add(key);
				return false;
			})) {
				shares = [];
				loadFailed = true;
				return;
			}
			shares = grants;
		} catch {
			if (session === current) {
				shares = [];
				loadFailed = true;
			}
		} finally {
			if (session === current) loading = false;
		}
	}

	function restoreDefault() {
		defAudience = myDefault?.audience ?? 'everyone';
		defLevel = myDefault?.level ?? 'none';
		defDeptId = myDefault?.audience === 'ou' ? String(myDefault.audienceRef) : '';
	}

	async function loadDefaults(current: { id: string }) {
		try {
			const ov = await getSharingOverview();
			if (session !== current || ov.defaultsEnabled !== true ||
				!Array.isArray(ov.myDefaults) || !Array.isArray(ov.inheritedDefaults) ||
				ov.inheritedDefaults.some(row => !row || !['org', 'ou', 'group'].includes(row.ownerScope) ||
					!['none', 'freebusy', 'read'].includes(row.level))) return;
			const saved = ov.myDefaults[0];
			if (ov.myDefaults.length && (saved?.ownerScope !== 'user' ||
				!['everyone', 'ou', 'group'].includes(saved.audience) ||
				(saved.audience === 'ou' && (!Number.isSafeInteger(saved.audienceRef) || saved.audienceRef <= 0)) ||
				!['none', 'freebusy', 'read'].includes(saved.level))) return;
			defaultsEnabled = true;
			inherited = ov.inheritedDefaults;
			myDefault = saved ?? null;
			restoreDefault();
		} catch {
			if (session === current) defaultsEnabled = false;
		}
	}

	// Departments for the "A department" audience, from the user-facing
	// directory tree (flat list with depth for indentation).
	$effect(() => {
		if (defaultsEnabled && defAudience === 'ou' && departments === null) {
			let active = true;
			setDirectoryAccountId('-1');
			directoryTree()
				.then((nodes) => {
					if (!active) return;
					const ids = new SvelteSet<string>();
					if (!Array.isArray(nodes) || nodes.some(node => {
						if (typeof node?.id !== 'string' || !node.id.trim() || ids.has(node.id) ||
							typeof node.name !== 'string' || !node.name.trim() ||
							!Number.isInteger(node.depth) || node.depth < 0 || node.depth >= nodes.length) return true;
						ids.add(node.id);
						return false;
					})) {
						defError = t('sharing.departments_failed');
						return;
					}
					departments = nodes;
				})
				.catch(() => { if (active) defError = t('sharing.departments_failed'); });
			return () => { active = false; };
		}
	});

	const departmentOptions = $derived(
		(departments ?? []).map((d) => ({ value: d.id, label: `${' '.repeat(d.depth)}${d.name}` }))
	);

	// 'group' is not user-settable (no user-facing group source) — offered only
	// to display/keep an existing group-audience default.
	const audienceOptions = $derived([
		{ value: 'everyone', label: t('sharing.audience.everyone') },
		{ value: 'ou', label: t('sharing.audience.ou') },
		...(myDefault?.audience === 'group' ? [{ value: 'group', label: t('sharing.audience.group') }] : [])
	]);

	// Most specific inherited baseline (group > ou > org) for the status line.
	const inheritedBaseline = $derived.by(() => {
		for (const scope of ['group', 'ou', 'org'] as const) {
			const row = inherited.find((r) => r.ownerScope === scope);
			if (row) return row;
		}
		return null;
	});

	async function saveDefault() {
		const current = session;
		if (!current || !defaultsEnabled || defSaving) return;
		const departmentId = Number(defDeptId);
		if (defAudience === 'ou' && (!Number.isSafeInteger(departmentId) || departmentId <= 0 ||
			String(departmentId) !== defDeptId || !departments?.some(node => node.id === defDeptId))) {
			defError = t('sharing.pick_department');
			return;
		}
		const audience = defAudience;
		const level = defLevel;
		const audienceRef = audience === 'ou' ? departmentId : audience === 'group' ? (myDefault?.audienceRef ?? 0) : 0;
		if (audience === 'group' && (myDefault?.audience !== 'group' ||
			!Number.isSafeInteger(audienceRef) || audienceRef <= 0)) {
			defError = t('mail.write_failed');
			restoreDefault();
			return;
		}
		defSaving = true;
		defError = '';
		try {
			const id = await setMyDefault(audience, audienceRef, level);
			if (session !== current) return;
			myDefault = { id, ownerScope: 'user', audience, audienceRef, level };
			showToast(
				t('sharing.default_saved', {
					audience: t(`sharing.audience.${audience}`),
					level: t(`sharing.level.${level}`)
				})
			);
		} catch (e) {
			if (session !== current) return;
			defError = parseError(e).message;
			// §6-D: the prior (persisted) value stays selected on failure.
			restoreDefault();
		} finally {
			if (session === current) defSaving = false;
		}
	}

	const levelOptions = $derived([
		{ value: 'freebusy', label: `${levelLabel('freebusy')} (freebusy)` },
		{ value: 'read', label: `${levelLabel('read')} (read)` },
		{ value: 'write', label: `${levelLabel('write')} (write)` },
		{ value: 'admin', label: `${levelLabel('admin')} (admin)` }
	]);

	function levelLabel(level: string): string {
		return localizedOrRaw(`calendar.share.level.${level}`, level);
	}

	function localizedOrRaw(key: string, fallback: string): string {
		const translated = t(key);
		return translated === key ? fallback : translated;
	}

	async function add() {
		const current = session;
		if (!current || busy || loading || loadFailed) return;
		const email = newEmail.trim();
		invalidEmail = !email || !!validateEmail(email);
		if (invalidEmail) return;
		busy = true;
		writeFailed = false;
		try {
			await shareCalendar(current.id, email, newLevel);
			if (session !== current) return;
			newEmail = '';
			newLevel = 'read';
			await refresh(current);
		} catch {
			if (session === current) writeFailed = true;
		} finally {
			if (session === current) busy = false;
		}
	}

	async function revoke(email: string) {
		const current = session;
		if (!current || busy || loading || loadFailed) return;
		busy = true;
		writeFailed = false;
		try {
			await revokeShare(current.id, email);
			if (session === current) await refresh(current);
		} catch {
			if (session === current) writeFailed = true;
		} finally {
			if (session === current) busy = false;
		}
	}
</script>

<Dialog {open} title={`${t('calendar.share.title')}${calendarName ? ` — ${calendarName}` : ''}`} onClose={onClose}>
	<div class="share-dialog">
		{#if defaultsEnabled}
			<section class="sd-default" aria-label={t('sharing.default_section')}>
				<h4 class="share-section">{t('sharing.default_section')}</h4>
				<div class="sd-default__controls">
					<Select
						label={t('sharing.audience_label')}
						value={defAudience}
						options={audienceOptions}
						onchange={(e: Event) => (defAudience = (e.currentTarget as HTMLSelectElement).value as SharingAudience)}
					/>
					{#if defAudience === 'ou'}
						<Select
							label={t('sharing.department_label')}
							value={defDeptId}
							options={[{ value: '', label: t('sharing.pick_department') }, ...departmentOptions]}
							onchange={(e: Event) => (defDeptId = (e.currentTarget as HTMLSelectElement).value)}
						/>
					{/if}
				</div>
				<div class="sd-default__level">
					<LevelSegment value={defLevel} label={t('sharing.level_label')} onChange={(l) => (defLevel = l)} />
					<Button variant="primary" size="sm" disabled={defSaving} onclick={saveDefault}>
						{t('common.save')}
					</Button>
				</div>
				{#if inheritedBaseline}
					<p class="sd-default__inherited">
						{t('sharing.inherited_line', {
							scope: t(`sharing.scope.${inheritedBaseline.ownerScope}`),
							level: t(`sharing.level.${inheritedBaseline.level}`)
						})}
					</p>
				{/if}
				{#if defError}
					<p class="sd-default__error" role="alert">{defError}</p>
				{/if}
			</section>
		{/if}

		<h4 class="share-section">{t('calendar.share.existing')}</h4>
		{#if loading}
			<div class="sd-loading"><Spinner size={16} label={t('calendar.share.title')} /></div>
		{:else if loadFailed}
			<p role="alert">{{ en: 'Could not load calendar access.', zh: '无法加载日历权限。', de: 'Kalenderzugriff konnte nicht geladen werden.' }[$locale]}</p>
		{:else if shares.length === 0}
			<p class="sd-empty">{t('calendar.share.empty')}</p>
		{:else}
			<ul class="sd-list">
				{#each shares as grant (grant.userEmail)}
					{@const label = levelLabel(grant.level)}
					<li class="sd-row">
						<div class="sd-person">
							<span class="sd-email">{grant.userEmail}</span>
							<span class="sd-level">{#if label !== grant.level}{label} {/if}<code>{grant.level}</code></span>
						</div>
						<Button
							variant="ghost"
							size="sm"
							disabled={busy}
							aria-label={[t('calendar.share.revoke'), grant.userEmail, calendarName]
								.filter(Boolean)
								.join(' — ')}
							onclick={() => revoke(grant.userEmail)}
						>
							{t('calendar.share.revoke')}
						</Button>
					</li>
				{/each}
			</ul>
		{/if}

		{#if writeFailed}
			<p role="alert">{t('mail.write_failed')}</p>
		{/if}
		<div class="sd-add">
			<Input label={t('calendar.share.add_email')} type="email" bind:value={newEmail} disabled={busy}
				error={invalidEmail ? t('contacts.editor.emailError') : ''} oninput={() => (invalidEmail = false)} />
			<Select
				aria-label={t('calendar.share.access_level')}
				disabled={busy}
				value={newLevel}
				options={levelOptions}
				onchange={(e: Event) => (newLevel = (e.currentTarget as HTMLSelectElement).value as CalendarShareLevel)}
			/>
			<Button variant="primary" size="sm" disabled={busy || loading || loadFailed || !calendarId} onclick={add}>
				{t('calendar.share.add')}
			</Button>
		</div>
	</div>

	{#snippet footer()}
		<Button variant="secondary" size="md" onclick={onClose}>{t('common.close')}</Button>
	{/snippet}
</Dialog>

<style>
	.share-dialog {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		container-type: inline-size;
		min-width: 0;
	}
	.share-section {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sd-loading {
		display: flex;
		justify-content: center;
		padding: var(--space-3);
	}
	.sd-empty {
		color: var(--text-secondary);
		font-size: var(--text-sm);
		margin: 0;
	}
	.sd-list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.sd-row {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
	}
	.sd-person {
		display: flex;
		flex-direction: column;
		min-width: 0;
	}
	.sd-email {
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	.sd-level {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sd-add {
		display: grid;
		grid-template-columns: minmax(0, 1fr) auto auto;
		gap: var(--space-2);
		align-items: end;
		border-top: 1px solid var(--border-subtle);
		padding-top: var(--space-3);
	}

	@container (max-width: 384px) {
		.sd-add {
			grid-template-columns: minmax(0, 1fr);
		}
	}
	.sd-default {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-3);
		background: var(--surface-sunken);
	}
	.sd-default__controls {
		display: flex;
		gap: var(--space-2);
		align-items: flex-end;
		flex-wrap: wrap;
	}
	.sd-default__level {
		display: flex;
		gap: var(--space-2);
		align-items: center;
		flex-wrap: wrap;
	}
	.sd-default__inherited {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.sd-default__error {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--danger-fg);
	}
</style>
