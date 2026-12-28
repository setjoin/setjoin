<svelte:options runes={true} />

<script module lang="ts">
	import type { Locale } from '$lib/i18n';

	const en = {
		title: 'Exchange ActiveSync',
		twoWay: 'Two-way sync',
		progress: (count: number, total: number) => `${count} of ${total} watermarks confirmed.`,
		stopped: 'Sync stopped',
		revoked: 'Access for your device was revoked. Changes no longer sync in either direction.',
		unavailable: 'Status unavailable',
		retry: 'Please check your sync status again later.',
		category: 'Category',
		deviceToServer: 'Device to server',
		serverToDevice: 'Server to device',
		folderSync: 'Folders (FolderSync)',
		mail: 'Mail',
		calendar: 'Calendar',
		contacts: 'Contacts',
		pending: 'Pending'
	};

	const messages = {
		en,
		zh: {
			title: 'Exchange ActiveSync',
			twoWay: '双向同步',
			progress: (count, total) => `已确认 ${count} 个同步水位，共 ${total} 个。`,
			stopped: '同步已停止',
			revoked: '您所用设备的访问权限已被撤销。设备与服务器之间不再同步更改。',
			unavailable: '状态不可用',
			retry: '请您稍后再查看同步状态。',
			category: '类别',
			deviceToServer: '从设备到服务器',
			serverToDevice: '从服务器到设备',
			folderSync: '文件夹（FolderSync）',
			mail: '邮件',
			calendar: '日历',
			contacts: '联系人',
			pending: '待确认'
		},
		de: {
			title: 'Exchange ActiveSync',
			twoWay: 'Zwei-Wege-Synchronisierung',
			progress: (count, total) => `${count} von ${total} Synchronisationsständen bestätigt.`,
			stopped: 'Synchronisierung gestoppt',
			revoked: 'Der Zugriff für Ihr Gerät wurde widerrufen. Sie können damit keine Änderungen mehr senden oder empfangen.',
			unavailable: 'Status nicht verfügbar',
			retry: 'Bitte prüfen Sie den Synchronisierungsstatus später erneut.',
			category: 'Kategorie',
			deviceToServer: 'Vom Gerät zum Server',
			serverToDevice: 'Vom Server zum Gerät',
			folderSync: 'Ordner (FolderSync)',
			mail: 'E-Mail',
			calendar: 'Kalender',
			contacts: 'Kontakte',
			pending: 'Ausstehend'
		}
	} satisfies Record<Locale, typeof en>;
</script>

<script lang="ts">
	import { Badge, Card } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { validateEasSync, type EasSyncSnapshot } from './validateEasSync';

	let { snapshot }: { snapshot: EasSyncSnapshot | null } = $props();

	const sync = $derived(validateEasSync(snapshot));
	const copy = $derived(messages[$locale]);
	const numbers = $derived(new Intl.NumberFormat($locale));
</script>

<section lang={$locale} aria-label={copy.title}>
	<Card title={copy.title}>
		<div role="status" aria-live="polite" aria-atomic="true">
			{#if sync.state === 'revoked'}
				<Badge variant="danger" dot label={copy.stopped} />
				<span>{copy.revoked}</span>
			{:else if sync.state === 'reported'}
				<Badge variant="info" dot label={copy.twoWay} />
				<span>{copy.progress(sync.confirmed, sync.rows.length * 2)}</span>
			{:else}
				<Badge variant="warning" dot label={copy.unavailable} />
				<span>{copy.retry}</span>
			{/if}
		</div>
		{#if sync.state === 'reported'}
			<table aria-label={copy.twoWay}>
				<thead>
					<tr>
						<th scope="col">{copy.category}</th>
						<th scope="col">{copy.deviceToServer}</th>
						<th scope="col">{copy.serverToDevice}</th>
					</tr>
				</thead>
				<tbody>
					{#each sync.rows as row (row.scope)}
						<tr>
							<th scope="row">{copy[row.scope]}</th>
							<td>{row.deviceToServer ? numbers.format(row.deviceToServer) : copy.pending}</td>
							<td>{row.serverToDevice ? numbers.format(row.serverToDevice) : copy.pending}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		{/if}
	</Card>
</section>

<style>
	section {
		min-inline-size: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		overflow-wrap: anywhere;
	}

	[role='status'] {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}

	[role='status'] :global(.badge) {
		height: auto;
		white-space: normal;
		font-size: var(--text-sm);
	}

	table {
		inline-size: 100%;
		table-layout: fixed;
		border-collapse: collapse;
		margin-block-start: var(--space-3);
		font-variant-numeric: tabular-nums;
	}

	th, td {
		padding-block: var(--space-2);
		text-align: end;
	}

	th {
		font-weight: var(--weight-medium);
	}

	thead {
		color: var(--text-secondary);
		vertical-align: bottom;
	}

	th:first-child {
		text-align: start;
	}

	td, th + th {
		padding-inline-start: var(--space-2);
	}

	tbody tr {
		border-block-start: thin solid var(--border-default);
	}
</style>
