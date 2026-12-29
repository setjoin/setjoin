<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal, tick, untrack } from 'svelte';
	import { SvelteMap } from 'svelte/reactivity';
	import { Badge, Button, Card, Dialog, ListSkeleton } from '$lib/components/ui';
	import { locale, t, type Locale } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import { authenticated, authGeneration, authInitializing, impersonating, user } from '$lib/stores/auth';
	import { discoveryRevision, effectiveCaps, isGuestSession, jmapSession, sessionResolved } from '$lib/stores/session';
	import { actions, readPartnerships, type Action, type PartnershipRow, type PartnershipSnapshot } from './partnerships';

	let { data }: { data?: { eas?: PartnershipSnapshot } } = $props();
	const id = $props.id();

	const en = {
		title: 'Mobile devices', denied: 'You can’t view mobile devices with this account.',
		devices: 'ActiveSync devices', device: 'Device', empty: 'No ActiveSync devices.',
		unavailable: 'ActiveSync devices are unavailable.', sync: 'Last sync (UTC)', never: 'Never',
		unverified: 'Remote wipe and revoke are unavailable until the device partnerships can be verified.',
		Active: 'Active', PolicyStale: 'Policy stale', WipePending: 'Wipe pending', Wiped: 'Wiped', Revoked: 'Revoked',
		blocked: 'Access blocked', pending: 'Waiting for the device to acknowledge the wipe.',
		acknowledged: 'The device received the wipe request. Completion is unconfirmed.',
		Current: 'Current', Mismatch: 'PolicyKey mismatch', Missing: 'PolicyKey missing', inactive: 'Not in use',
		wipe: 'Remote wipe', revoke: 'Revoke', erase: 'Wipe device', remove: 'Revoke access',
		wipeWarning: 'Remote wipe can erase all data on this device. You cannot undo this action.',
		revokeWarning: 'Revoking this partnership stops ActiveSync on this device. You cannot undo this action.',
		sending: 'Sending request…', sent: 'Request sent. Waiting for updated device status.',
		failed: 'Could not confirm the request. Check device status before trying again.'
	};
	const copy = {
		en,
		zh: {
			title: '移动设备', denied: '您无法使用此账户查看移动设备。',
			devices: 'ActiveSync 设备', device: '设备', empty: '没有 ActiveSync 设备。',
			unavailable: '无法获取 ActiveSync 设备列表。', sync: '上次同步时间 (UTC)', never: '从未同步',
			unverified: '验证设备合作关系后，才能使用远程擦除和撤销功能。',
			Active: '正常', PolicyStale: '策略已过期', WipePending: '等待擦除', Wiped: '已擦除', Revoked: '已撤销',
			blocked: '访问已被阻止', pending: '正在等待设备确认收到擦除请求。',
			acknowledged: '设备已收到擦除请求，尚未确认擦除完成。',
			Current: '最新', Mismatch: 'PolicyKey 不匹配', Missing: '缺少 PolicyKey', inactive: '未生效',
			wipe: '远程擦除', revoke: '撤销', erase: '擦除设备', remove: '撤销访问权限',
			wipeWarning: '远程擦除可能会清除此设备上的所有数据，且无法撤销。',
			revokeWarning: '撤销此合作关系将停止此设备上的 ActiveSync 同步，且无法撤销。',
			sending: '正在发送请求…', sent: '请求已发送，正在等待设备状态更新。',
			failed: '无法确认请求。请先检查设备状态再重试。'
		},
		de: {
			title: 'Mobilgeräte', denied: 'Sie können mit diesem Konto keine Mobilgeräte anzeigen.',
			devices: 'ActiveSync-Geräte', device: 'Gerät', empty: 'Keine ActiveSync-Geräte.',
			unavailable: 'ActiveSync-Geräte sind nicht verfügbar.', sync: 'Letzte Synchronisierung (UTC)', never: 'Nie',
			unverified: 'Fernlöschung und Widerruf sind erst nach Prüfung der Gerätepartnerschaften verfügbar.',
			Active: 'Aktiv', PolicyStale: 'Richtlinie veraltet', WipePending: 'Löschung ausstehend',
			Wiped: 'Gelöscht', Revoked: 'Widerrufen', blocked: 'Zugriff gesperrt',
			pending: 'Das Gerät muss den Empfang des Löschbefehls noch bestätigen.',
			acknowledged: 'Das Gerät hat den Löschbefehl erhalten. Die Ausführung ist noch nicht bestätigt.',
			Current: 'Aktuell', Mismatch: 'PolicyKey stimmt nicht überein', Missing: 'PolicyKey fehlt', inactive: 'Inaktiv',
			wipe: 'Fernlöschung', revoke: 'Widerrufen', erase: 'Gerät löschen', remove: 'Zugriff widerrufen',
			wipeWarning: 'Die Fernlöschung kann alle Daten auf diesem Gerät löschen. Dies lässt sich nicht rückgängig machen.',
			revokeWarning: 'Der Widerruf beendet die ActiveSync-Synchronisierung auf diesem Gerät. Dies lässt sich nicht rückgängig machen.',
			sending: 'Anfrage wird gesendet…', sent: 'Anfrage gesendet. Der Gerätestatus wird aktualisiert.',
			failed: 'Anfrage nicht bestätigt. Prüfen Sie vor einem erneuten Versuch den Gerätestatus.'
		}
	} satisfies Record<Locale, typeof en>;
	const text = $derived(copy[$locale]);
	const checking = $derived($authInitializing || ($authenticated && !$sessionResolved));
	const allowed = $derived($authenticated && !$authInitializing && !$impersonating && $sessionResolved
		&& $user?.accountType === 'member' && !$isGuestSession
		&& ($jmapSession?.isGuest === undefined || $jmapSession.isGuest === false)
		&& $effectiveCaps.enabledApps.includes('mail'));
	type RequestState = { row: PartnershipRow; status: 'sending' | 'sent' | 'failed' };
	const actorKey = $derived($user && JSON.stringify([$user.userId, $user.email, $user.hasMailbox]));
	const owner = $derived(allowed && actorKey ? {
		user: untrack(() => $user), auth: $authGeneration, discovery: $discoveryRevision, login: mailLoginSignal(),
		requests: new SvelteMap<string, RequestState>()
	} : null);

	// A login can end before the session stores publish a replacement.
	let endedLogin = $state.raw<AbortSignal>();
	const active = $derived(!!owner && !owner.login.aborted && owner.login !== endedLogin);
	$effect.pre(() => {
		const login = owner?.login;
		if (!login || login.aborted) return;
		login.addEventListener('abort', () => { endedLogin = login; }, { once: true, signal: getAbortSignal() });
	});

	const snapshot = $derived(data?.eas);
	const rows = $derived(active ? readPartnerships(snapshot, owner, $jmapSession) : null);
	type Selection = { row: PartnershipRow; action: Action };
	let selection = $state.raw<Selection | null>(null);
	const selected = $derived(selection && rows?.includes(selection.row) ? selection : null);
	$effect.pre(() => {
		if (selection && !selected) {
			void focusDevice(selection.row.deviceId);
			selection = null;
		}
	});

	async function focusDevice(deviceId: string) {
		const scope = owner;
		await tick();
		if (!active || scope !== owner) return;
		const index = rows?.findIndex(row => row.deviceId === deviceId) ?? -1;
		document.getElementById(index < 0 ? id + '-devices' : id + '-device-' + index)?.focus();
	}

	function requestStatus(row: PartnershipRow) {
		const request = owner?.requests.get(row.deviceId);
		if (!request || (row.state !== 'Active' && row.state !== 'PolicyStale')) return null;
		// Keep a command locked during a refresh. Only a later read can settle its outcome.
		return request.status === 'sending' || request.row === row ? request.status : null;
	}

	function review(row: PartnershipRow, action: Action) {
		if (!selection && rows?.includes(row) && row[action] && !requestStatus(row)) {
			selection = { row, action };
		}
	}

	async function submit() {
		const target = selected;
		const scope = owner;
		if (!target || !scope || scope.login.aborted) return;
		const { row, action } = target;
		const command = row[action];
		if (!command || requestStatus(row)) return;
		selection = null;
		scope.requests.set(row.deviceId, { row, status: 'sending' });
		void focusDevice(row.deviceId);
		let status: 'sent' | 'failed';
		try {
			await command(row.deviceId, scope.login);
			status = 'sent';
		} catch {
			status = 'failed';
		}
		if (scope !== owner || scope.login.aborted) return;
		const current = rows?.find(device => device.deviceId === row.deviceId);
		if (current) scope.requests.set(row.deviceId, { row: current, status });
		else scope.requests.delete(row.deviceId);
	}
</script>

<div class="mobile-devices" lang={$locale}>
	<h1>{text.title}</h1>
	<p role="status" aria-atomic="true">{#if checking}{t('common.loading')}{/if}</p>
	<p role="alert" aria-atomic="true">{#if !checking && !active}{text.denied}{/if}</p>
	{#if checking}
		<div aria-hidden="true">
			<ListSkeleton rows={3} label={t('common.loading')} />
		</div>
	{:else if active}
		{#key owner}
			<a href="/settings">{t('settings.title')}</a>
			<Card>
				<section aria-labelledby="{id}-devices">
					<h2 id="{id}-devices" tabindex="-1">{text.devices}</h2>
					{#if !rows}
						<p role="alert">{text.unavailable}</p>
						<p>{text.unverified}</p>
					{:else if !rows.length}
						<p role="status">{text.empty}</p>
					{:else}
						<ul>
							{#each rows as row, index (row.deviceId)}
								{@const label = id + '-device-' + index}
								{@const status = requestStatus(row)}
								{@const blocked = row.state !== 'Active'}
								<li>
									<div class="heading">
										<h3 id={label} tabindex="-1">{text.device} {index + 1} <bdi>{row.masked}</bdi></h3>
										{#if !status}
											<Badge dot variant={blocked ? 'danger' : 'success'} label={text[row.state]} />
										{/if}
									</div>
									{#if blocked}
										<p class="blocked">
											<strong>{text.blocked}</strong>
											{#if row.wipeAck === 'Pending' || (row.state === 'WipePending' && row.wipeAck === 'None')}
												{text.pending}
											{:else if row.state === 'WipePending'}
												{text.acknowledged}
											{/if}
										</p>
									{/if}
									<dl>
										<div>
											<dt>PolicyKey</dt>
											<dd>
												{#if row.policyKeyStatus !== 'Current'}
													<p role="alert">{text[row.policyKeyStatus]}</p>
												{:else}
													{blocked || status ? text.inactive : text.Current}
												{/if}
											</dd>
										</div>
										<div>
											<dt>{text.sync}</dt>
											<dd>
												{#if row.lastSyncUtc}
													<time datetime={row.lastSyncUtc}>{row.lastSyncUtc}</time>
												{:else}
													{text.never}
												{/if}
											</dd>
										</div>
									</dl>
									{#if status === 'failed'}
										<p role="alert">{text.failed}</p>
									{:else if status}
										<p role="status">{text[status]}</p>
									{:else if row.wipe || row.revoke}
										<div class="actions" role="group" aria-labelledby={label}>
											{#each actions as action (action)}
												{#if row[action]}
													<Button variant="secondary" aria-haspopup="dialog" aria-describedby={label}
														onclick={() => review(row, action)}>{text[action]}</Button>
												{/if}
											{/each}
										</div>
									{/if}
								</li>
							{/each}
						</ul>
					{/if}
					{#if selected}
						{@const wiping = selected.action === 'wipe'}
						<Dialog open title={text[selected.action]} onClose={() => selection = null} focusableBody>
							<p id="{id}-target">{text.device} <bdi>{selected.row.deviceId}</bdi></p>
							<p class="impact" id="{id}-impact">{wiping ? text.wipeWarning : text.revokeWarning}</p>
							{#snippet footer()}
								<Button variant="secondary" onclick={() => selection = null}>{t('common.cancel')}</Button>
								<Button variant="danger" aria-describedby="{id}-target {id}-impact"
									onclick={() => void submit()}>{wiping ? text.erase : text.remove}</Button>
							{/snippet}
						</Dialog>
					{/if}
				</section>
			</Card>
		{/key}
	{/if}
</div>

<style>
	.mobile-devices {
		height: 100%;
		overflow-y: auto;
		max-width: 90ch;
		margin-inline: auto;
		padding: var(--space-4);
		color: var(--text-primary);
		font-size: var(--text-md);
		overflow-wrap: anywhere;
	}
	h1 {
		margin: 0 0 var(--space-3);
		font-size: var(--text-xl);
	}
	p { margin: 0; }
	p[role="alert"] { color: var(--danger-fg); }
	section, li {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		gap: var(--space-3);
		font-size: var(--text-sm);
	}
	h2, h3, ul, dl, dd { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	bdi, time { font-family: var(--font-mono); }
	ul { list-style: none; padding: 0; }
	li { padding-block: var(--space-4); border-top: 1px solid var(--border-default); }
	.heading, dl, .actions { display: flex; flex-wrap: wrap; gap: var(--space-2); }
	.heading { justify-content: space-between; align-items: center; }
	.blocked { color: var(--danger-fg); }
	dl { column-gap: var(--space-6); }
	dt { color: var(--text-secondary); }
	.impact { margin-top: var(--space-2); }
	section :global(.sj-dialog__footer) { flex-wrap: wrap; }
	section :global(.sj-btn) {
		min-height: var(--control-height);
		height: auto;
		max-width: 100%;
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (pointer: coarse), (max-width: 767px) {
		section :global(.sj-btn), section :global(.sj-dialog__close) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}
	a {
		display: inline-flex;
		align-items: center;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		margin-bottom: var(--space-2);
	}
	a:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	h2:focus-visible, h3:focus-visible { box-shadow: var(--focus-ring); }

	@media (forced-colors: active) {
		li { border-color: CanvasText; }
		h2:focus-visible, h3:focus-visible, section :global(:is(.sj-btn, .sj-dialog__close):focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
		}
		a:focus-visible {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
