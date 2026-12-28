<svelte:options runes={true} />

<script lang="ts">
	import { Badge, Button } from '$lib/components/ui';
	import { locale } from '$lib/i18n';
	import { envelopeModel, type EnvelopeProps } from './envelopeModel';

	interface Props extends EnvelopeProps {
		/** Ask the host to export the unchanged signed PDF, subject to fresh authorization. */
		onExport?: (signedSha256: string) => void;
	}

	let props: Props = $props();
	const statusId = $props.id();
	const view = $derived(envelopeModel(props));
	const labels = $derived({
		en: {
			title: 'Outer envelope encryption',
			unwrapped_verified: 'Envelope opened. The signed PDF bytes match the original.',
			encrypted_outer_intact: 'The encrypted envelope is intact. Open it to verify the PDF.',
			tampered: 'The envelope or signed PDF has changed or is incomplete.',
			wrong_key: 'The key could not open this envelope.',
			signature_unverified: 'The PDF signature or signed bytes could not be verified.',
			verified: 'Signature verified',
			blocked: 'Export blocked.',
			export: 'Export signed PDF'
		},
		zh: {
			title: '外层信封加密',
			unwrapped_verified: '已打开信封。已签名 PDF 的字节与原件一致。',
			encrypted_outer_intact: '加密信封完整。请打开信封以验证 PDF。',
			tampered: '信封或已签名的 PDF 已被更改或不完整。',
			wrong_key: '密钥不正确，无法打开信封。',
			signature_unverified: '无法验证 PDF 签名或已签名的字节。',
			verified: '签名已验证',
			blocked: '已禁止导出。',
			export: '导出已签名的 PDF'
		},
		de: {
			title: 'Verschlüsselung der äußeren Hülle',
			unwrapped_verified: 'Hülle geöffnet. Die signierte PDF stimmt bytegenau mit dem Original überein.',
			encrypted_outer_intact: 'Die verschlüsselte Hülle ist intakt. Öffnen Sie sie, um die PDF zu prüfen.',
			tampered: 'Die Hülle oder die signierte PDF wurde verändert oder ist unvollständig.',
			wrong_key: 'Der Schlüssel passt nicht zu dieser Hülle.',
			signature_unverified: 'Die Signatur oder die signierten PDF-Daten konnten nicht geprüft werden.',
			verified: 'Signatur geprüft',
			blocked: 'Export gesperrt.',
			export: 'Signierte PDF exportieren'
		}
	}[$locale]);

	function requestExport() {
		const current = envelopeModel(props);
		if (current.canExport && view.canExport && current.signedSha256 === view.signedSha256) {
			props.onExport?.(current.signedSha256);
		}
	}
</script>

{#if view.status !== 'disabled'}
	<div class="envelope">
		<div role="status" id={statusId} data-envelope-status={view.status}>
			<strong>{labels.title}</strong>
			{#if view.canExport}
				<Badge dot variant="success" label={labels.verified} />
			{/if}
			<span>
				{labels[view.status]}
				{#if !view.canExport}{labels.blocked}{/if}
			</span>
		</div>
		<Button
			variant="secondary"
			aria-describedby={statusId}
			disabled={!view.canExport || typeof props.onExport !== 'function'}
			onclick={requestExport}
		>{labels.export}</Button>
	</div>
{/if}

<style>
	.envelope, [role='status'] {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
	}

	.envelope {
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
	}

	[role='status'] {
		flex: 1 1 36ch;
		overflow-wrap: anywhere;
	}

	[role='status'] > span {
		flex-basis: 100%;
	}

	@media (forced-colors: active) {
		.envelope { border-color: ButtonBorder; }
	}
</style>
