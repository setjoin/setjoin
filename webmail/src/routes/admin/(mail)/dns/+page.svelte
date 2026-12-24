<svelte:options runes={true} />

<script lang="ts">
	import { adminDNSGenerate, adminDNSVerify, type DNSRecords, type DNSHealth, adminGetTLSPolicy, adminPutTLSPolicy, type TLSPolicy } from '$lib/admin/client';
	import { adminPermissions, hasPermission } from '$lib/stores/auth';
	import { Card, Button, Badge, Input, Radio, Checkbox, EmptyState, Tag } from '$lib/components/ui';
	import { t } from '$lib/i18n';
	import { onMount, tick } from 'svelte';
	import { parseError } from '$lib/errors';
	import { errorStatus, isValidDomainName, normalizePolicyDomain } from '$lib/admin/domainInput';

	type DomainList = 'enforce' | 'skip';
	type DomainConflict = { source: DomainList; domain: string; kind: 'duplicate' | 'conflict' | 'invalid' };

	let domain = $state('');
	let records = $state<DNSRecords | null>(null);
	let recordsDomain = $state('');
	let health = $state<DNSHealth | null>(null);
	let healthDomain = $state('');
	let generating = $state(false);
	let verifying = $state(false);
	let generateError = $state('');
	let verifyError = $state('');
	let domainEpoch = 0;
	let generateRequest = 0;
	let verifyRequest = 0;

	let tlsPolicy = $state<TLSPolicy | null>(null);
	let tlsPolicyLoaded = $state(false);
	let tlsPolicyLoading = $state(false);
	let tlsPolicySaving = $state(false);
	let tlsPolicyError = $state('');
	let tlsPolicySaved = $state(false);
	let savedTimer: ReturnType<typeof setTimeout> | undefined;
	let disposed = false;
	let enforceInput = $state('');
	let skipInput = $state('');
	let enforceConflict = $state<DomainConflict | null>(null);
	let skipConflict = $state<DomainConflict | null>(null);

	const canWriteTLS = $derived(hasPermission($adminPermissions, 'security.write'));

	function onDomainInput(next: string) {
		if (next === domain) return;
		domain = next;
		domainEpoch += 1;
		generateRequest += 1;
		verifyRequest += 1;
		generating = false;
		verifying = false;
		records = null;
		recordsDomain = '';
		health = null;
		healthDomain = '';
		generateError = '';
		verifyError = '';
	}

	async function generate() {
		const submitted = domain.trim();
		if (!submitted || generating || verifying) return;
		const epoch = domainEpoch;
		const requestId = ++generateRequest;
		generating = true;
		generateError = '';
		records = null;
		recordsDomain = '';
		try {
			const res = await adminDNSGenerate(submitted);
			if (epoch !== domainEpoch || requestId !== generateRequest) return;
			records = res;
			recordsDomain = res.domain || submitted;
			verifyError = '';
		} catch (e) {
			if (epoch !== domainEpoch || requestId !== generateRequest) return;
			generateError = parseError(e).message;
		} finally {
			if (requestId === generateRequest) generating = false;
		}
	}

	async function verify() {
		const submitted = domain.trim();
		if (!submitted || generating || verifying) return;
		const epoch = domainEpoch;
		const requestId = ++verifyRequest;
		verifying = true;
		verifyError = '';
		health = null;
		healthDomain = '';
		try {
			const res = await adminDNSVerify(submitted);
			if (epoch !== domainEpoch || requestId !== verifyRequest) return;
			health = res;
			healthDomain = res.domain || submitted;
			generateError = '';
		} catch (e) {
			if (epoch !== domainEpoch || requestId !== verifyRequest) return;
			verifyError = parseError(e).message;
		} finally {
			if (requestId === verifyRequest) verifying = false;
		}
	}

	async function loadTLSPolicy() {
		if (tlsPolicyLoading || tlsPolicySaving) return;
		tlsPolicyLoading = true;
		tlsPolicyError = '';
		try {
			const res = await adminGetTLSPolicy();
			tlsPolicy = { ...res, pqc_enabled: res.pqc_enabled ?? true };
			tlsPolicyLoaded = true;
		} catch (e) {
			tlsPolicyLoaded = false;
			tlsPolicyError = parseError(e).message;
		} finally {
			tlsPolicyLoading = false;
		}
	}

	async function saveTLSPolicy() {
		if (!tlsPolicy || tlsPolicySaving || !tlsPolicyLoaded || !canWriteTLS) return;
		const snapshot = tlsPolicy;
		if (savedTimer) clearTimeout(savedTimer);
		tlsPolicySaving = true;
		tlsPolicyError = '';
		tlsPolicySaved = false;
		try {
			await adminPutTLSPolicy(snapshot);
			if (disposed || snapshot !== tlsPolicy) return;
			tlsPolicySaved = true;
			savedTimer = setTimeout(() => { tlsPolicySaved = false; }, 3000);
		} catch (e) {
			tlsPolicyError = errorStatus(e) === 403
				? t('admin.dns_review.permission_denied')
				: parseError(e).message;
		} finally {
			tlsPolicySaving = false;
		}
	}

	function mxHostForDane(mx: string | undefined, domain: string): string {
		const base = normalizePolicyDomain(domain);
		const fallback = base ? `mail.${base}` : 'mail';
		const tokens = (mx ?? '').trim().split(/\s+/).filter(Boolean);
		if (tokens.length === 0) return fallback;
		// The backend emits a full zone record: "{domain} IN MX 10 {host}."
		// Accept an optional TTL before the case-insensitive "IN MX".
		const inMx = tokens.findIndex(
			(token, i) => token.toLowerCase() === 'in' && tokens[i + 1]?.toLowerCase() === 'mx',
		);
		if (inMx >= 0) {
			const host = tokens[inMx + 3];
			const normalized = host ? normalizePolicyDomain(host) : '';
			return normalized && isValidDomainName(normalized) ? normalized : fallback;
		}
		const host = /^\d+$/.test(tokens[0]) ? tokens[1] : tokens[0];
		if (!host) return fallback;
		const normalized = normalizePolicyDomain(host);
		return normalized && isValidDomainName(normalized) ? normalized : fallback;
	}

	function onEnforceInput(next: string) {
		enforceInput = next;
		enforceConflict = null;
	}

	function onSkipInput(next: string) {
		skipInput = next;
		skipConflict = null;
	}

	function isConflicted(conflict: DomainConflict | null, source: DomainList, value: string) {
		return conflict !== null && conflict.kind !== 'invalid' && conflict.source === source && conflict.domain === normalizePolicyDomain(value);
	}

	function listValues(list: DomainList): string[] {
		if (!tlsPolicy) return [];
		return list === 'enforce' ? tlsPolicy.enforce_domains : tlsPolicy.skip_domains;
	}

	function tagAnchorId(list: DomainList, index: number) {
		return `tls-${list}-${index}`;
	}

	function locateHref(fallbackList: DomainList, conflict: DomainConflict): string {
		const list = conflict.source;
		const index = listValues(list).findIndex((value) => normalizePolicyDomain(value) === conflict.domain);
		return index >= 0 ? `#${tagAnchorId(list, index)}` : `#tls-${fallbackList}-list`;
	}

	async function locateConflict(conflict: DomainConflict | null) {
		if (!conflict || conflict.kind === 'invalid') return;
		const list = conflict.source;
		const index = listValues(list).findIndex((value) => normalizePolicyDomain(value) === conflict.domain);
		if (index < 0) return;
		await tick();
		const target = document.getElementById(tagAnchorId(list, index));
		if (!target) return;
		target.focus({ preventScroll: true });
		if (typeof target.scrollIntoView === 'function') target.scrollIntoView({ block: 'nearest' });
	}

	function conflictEntry(source: DomainList, normalized: string): DomainConflict {
		if (listValues(source).some((value) => normalizePolicyDomain(value) === normalized)) {
			return { source, domain: normalized, kind: 'duplicate' };
		}
		const other: DomainList = source === 'enforce' ? 'skip' : 'enforce';
		if (listValues(other).some((value) => normalizePolicyDomain(value) === normalized)) {
			return { source: other, domain: normalized, kind: 'conflict' };
		}
		return { source, domain: normalized, kind: 'duplicate' };
	}

	function addEnforceDomain() {
		if (!tlsPolicy || !canWriteTLS) return;
		const d = normalizePolicyDomain(enforceInput);
		if (!d || !isValidDomainName(d)) {
			enforceConflict = { source: 'enforce', domain: d, kind: 'invalid' };
			return;
		}
		const duplicate = listValues('enforce').some((value) => normalizePolicyDomain(value) === d);
		const cross = listValues('skip').some((value) => normalizePolicyDomain(value) === d);
		if (duplicate || cross) {
			enforceConflict = conflictEntry('enforce', d);
			return;
		}
		tlsPolicySaved = false;
		tlsPolicy = { ...tlsPolicy, enforce_domains: [...tlsPolicy.enforce_domains, d] };
		enforceInput = '';
		enforceConflict = null;
	}

	function removeEnforceDomain(index: number) {
		if (!tlsPolicy || !canWriteTLS) return;
		tlsPolicySaved = false;
		tlsPolicy = { ...tlsPolicy, enforce_domains: tlsPolicy.enforce_domains.filter((_, i) => i !== index) };
		enforceConflict = null;
		skipConflict = null;
	}

	function addSkipDomain() {
		if (!tlsPolicy || !canWriteTLS) return;
		const d = normalizePolicyDomain(skipInput);
		if (!d || !isValidDomainName(d)) {
			skipConflict = { source: 'skip', domain: d, kind: 'invalid' };
			return;
		}
		const duplicate = listValues('skip').some((value) => normalizePolicyDomain(value) === d);
		const cross = listValues('enforce').some((value) => normalizePolicyDomain(value) === d);
		if (duplicate || cross) {
			skipConflict = conflictEntry('skip', d);
			return;
		}
		tlsPolicySaved = false;
		tlsPolicy = { ...tlsPolicy, skip_domains: [...tlsPolicy.skip_domains, d] };
		skipInput = '';
		skipConflict = null;
	}

	function removeSkipDomain(index: number) {
		if (!tlsPolicy || !canWriteTLS) return;
		tlsPolicySaved = false;
		tlsPolicy = { ...tlsPolicy, skip_domains: tlsPolicy.skip_domains.filter((_, i) => i !== index) };
		enforceConflict = null;
		skipConflict = null;
	}

	function setGlobalMode(mode: TLSPolicy['global_mode']) {
		if (!tlsPolicy || !canWriteTLS) return;
		tlsPolicySaved = false;
		tlsPolicy = { ...tlsPolicy, global_mode: mode };
	}

	function setPqcEnabled(enabled: boolean) {
		if (!tlsPolicy || !canWriteTLS) return;
		tlsPolicySaved = false;
		tlsPolicy = { ...tlsPolicy, pqc_enabled: enabled };
	}

	onMount(() => {
		void loadTLSPolicy();
		return () => {
			domainEpoch++;
			if (savedTimer) clearTimeout(savedTimer);
			disposed = true;
		};
	});
</script>

<div class="sj-dns-page">
	<header class="sj-page-head">
		<h1>DNS Wizard</h1>
	</header>

	<div class="sj-search-bar">
		<div class="sj-domain-field">
			<label for="dns-domain-input" class="sj-domain-label">{t('admin.dns_review.domain_label')}</label>
			<Input id="dns-domain-input" placeholder="example.com" value={domain} oninput={(e) => onDomainInput((e.target as HTMLInputElement).value)} />
		</div>
		<div class="sj-domain-actions">
			<Button variant="primary" size="sm" onclick={generate} disabled={generating || verifying || !domain.trim()}>{generating ? 'Generating...' : 'Generate Records'}</Button>
			<Button variant="secondary" size="sm" onclick={verify} disabled={generating || verifying || !domain.trim()}>{verifying ? 'Verifying...' : 'Verify DNS'}</Button>
		</div>
	</div>

	{#if generateError}
		<div class="sj-alert sj-alert--danger" role="alert">{generateError}</div>
	{/if}
	{#if verifyError}
		<div class="sj-alert sj-alert--danger" role="alert">{verifyError}</div>
	{/if}

	{#if generating || records}
		<div class="sj-dns-status" role="status" aria-live="polite" aria-busy={generating}>
			{#if generating}
				{t('admin.dns_review.generating_status')}
			{:else if records}
				{t('admin.dns_review.generated_for')} <code class="sj-dns-status-domain">{recordsDomain}</code>
			{/if}
		</div>
	{/if}
	{#if verifying || health}
		<div class="sj-dns-status" role="status" aria-live="polite" aria-busy={verifying}>
			{#if verifying}
				{t('admin.dns_review.verifying_status')}
			{:else if health}
				{t('admin.dns_review.verified_for')} <code class="sj-dns-status-domain">{healthDomain}</code>
			{/if}
		</div>
	{/if}

	{#if !records && !health && !generating && !verifying && !generateError && !verifyError}
		<EmptyState title="Enter a domain name and generate DNS records." />
	{/if}

	{#if records}
		{@const r = records}
		{@const recordCards = [
			{ title: 'A Record', content: r.recommendedA },
			{ title: 'MX Record', content: r.mx },
			{ title: 'SPF Record', content: r.spf },
			...r.dkim.map(d => ({ title: 'DKIM Record (' + d.selector + ')', content: d.record })),
			{ title: 'DMARC Record', content: r.dmarc },
			{ title: 'MTA-STS Record', content: r.mtasts || 'N/A' },
		]}
		{#each recordCards as rc, i (rc.title + i)}
			<Card>
				{#snippet children()}
					<code class="sj-dns-code">{rc.content}</code>
				{/snippet}
			</Card>
		{/each}

		<Card>
			{#snippet children()}
				<code class="sj-dns-code">{r.tlsa || 'N/A'}</code>
				<p class="sj-dns-note">
					<strong>DANE-EE (3 1 1):</strong> Pins the server TLS certificate SHA-256 hash.
					This record requires <strong>DNSSEC</strong> to be enabled on your domain.
					Generate the hash with:<br/>
					<code>openssl x509 -in /path/to/cert.pem -noout -fingerprint -sha256 | sed 's/.*=//' | tr -d ':'</code>
				</p>
			{/snippet}
		</Card>

		<Card>
			{#snippet children()}
				<div class="sj-dns-guide">
					<ol>
						<li><strong>Enable DNSSEC</strong> at your domain registrar (Cloudflare: one click; Route53: enable DNSSEC signing; self-hosted: sign zone with <code>dnssec-signzone</code>)</li>
						<li><strong>Publish DS record</strong> in your parent zone -- your registrar provides this after enabling DNSSEC</li>
						<li><strong>Verify DNSSEC</strong>: <code>dig +dnssec {recordsDomain} SOA</code> -- look for <code>ad</code> flag (Authenticated Data)</li>
						<li><strong>Publish TLSA record</strong> above once DNSSEC is active on your domain</li>
						<li><strong>Verify DANE</strong>: <code>dig +dnssec _25._tcp.{mxHostForDane(r.mx, recordsDomain)} TLSA</code></li>
					</ol>
				</div>
			{/snippet}
		</Card>

		{#if r.reverseDns}
			<Card>
				{#snippet children()}
					<code class="sj-dns-code">{r.reverseDns}</code>
				{/snippet}
			</Card>
		{/if}
	{/if}

	<!-- Outbound TLS Policy -->
	<Card title="Outbound TLS Policy">
		{#snippet children()}
			{#if tlsPolicyError}
				<div class="sj-alert sj-alert--danger" role="alert">{tlsPolicyError}</div>
			{/if}

			{#if tlsPolicyLoading || (!tlsPolicy && !tlsPolicyLoaded && !tlsPolicyError)}
				<p class="sj-hint">Loading...</p>
			{:else if tlsPolicy}
				{#if !canWriteTLS}
					<p class="sj-tls-readonly" role="status">{t('admin.dns_review.read_only')}</p>
				{/if}
				<div class="sj-tls-section">
					<span class="sj-tls-label">Global Mode</span>
					<div class="sj-tls-options">
						<Radio name="tls-mode" value="opportunistic" checked={tlsPolicy.global_mode === 'opportunistic'} label="Opportunistic" disabled={!canWriteTLS} onchange={() => setGlobalMode('opportunistic')} />
						<Radio name="tls-mode" value="enforce" checked={tlsPolicy.global_mode === 'enforce'} label="Enforce" disabled={!canWriteTLS} onchange={() => setGlobalMode('enforce')} />
					</div>
				</div>

				<div class="sj-tls-section">
					<Checkbox
						id="outbound-tls-pqc"
						checked={tlsPolicy.pqc_enabled ?? true}
						label="Post-quantum hybrid TLS (X25519MLKEM768)"
						disabled={!canWriteTLS}
						onchange={(e) => setPqcEnabled(e.currentTarget.checked)}
					/>
					<p class="sj-pqc-hint">
						Offer hybrid X25519MLKEM768 key exchange on outbound STARTTLS with automatic classical fallback when middleboxes stall or reject large ClientHello messages. Host environment variable <code>TLS_PQC=0</code> overrides this setting.
					</p>
				</div>

				<div class="sj-tls-section">
					<label for="enforce-input" class="sj-tls-label">Enforce Domains</label>
					<div class="sj-tls-add-row">
						<Input id="enforce-input" placeholder="domain.example" value={enforceInput} disabled={!canWriteTLS} oninput={(e) => onEnforceInput((e.target as HTMLInputElement).value)} />
						<Button variant="ghost" size="sm" onclick={addEnforceDomain} disabled={!canWriteTLS}>Add</Button>
					</div>
					{#if enforceConflict}
						{@const conflict = enforceConflict}
						<div class="sj-alert sj-alert--danger sj-domain-conflict" role="alert">
							{#if conflict.kind === 'invalid'}
								<span>{t('admin.dns_review.invalid_domain')}</span>
							{:else}
								<span>{conflict.source === 'enforce' ? t('admin.dns_review.duplicate_enforce') : t('admin.dns_review.conflict_from_skip')}</span>
								<a class="sj-domain-conflict-link" href={locateHref('enforce', conflict)} onclick={(e) => { e.preventDefault(); void locateConflict(conflict); }}>{t('admin.dns_review.locate_record')}</a>
							{/if}
						</div>
					{/if}
					{#if tlsPolicy.enforce_domains.length === 0}
						<p class="sj-hint">No enforce domains</p>
					{:else}
						<div class="sj-tls-tags" id="tls-enforce-list">
							{#each tlsPolicy.enforce_domains as d, i (d + ':' + i)}
								<span id={tagAnchorId('enforce', i)} class="sj-tls-tag" tabindex="-1" class:sj-tls-tag--conflict={isConflicted(enforceConflict, 'enforce', d) || isConflicted(skipConflict, 'enforce', d)}>
									<Tag label={d} onremove={canWriteTLS ? () => removeEnforceDomain(i) : undefined} />
								</span>
							{/each}
						</div>
					{/if}
				</div>

				<div class="sj-tls-section">
					<label for="skip-input" class="sj-tls-label">Skip Domains</label>
					{#if tlsPolicy.skip_domains.length > 0}
						<div class="sj-alert sj-alert--warning">
							Mail to skip-listed domains is delivered in plaintext — STARTTLS is bypassed, so it can be read or altered in transit. Use only for domains whose TLS is genuinely broken.
						</div>
					{/if}
					<div class="sj-tls-add-row">
						<Input id="skip-input" placeholder="domain.example" value={skipInput} disabled={!canWriteTLS} oninput={(e) => onSkipInput((e.target as HTMLInputElement).value)} />
						<Button variant="ghost" size="sm" onclick={addSkipDomain} disabled={!canWriteTLS}>Add</Button>
					</div>
					{#if skipConflict}
						{@const conflict = skipConflict}
						<div class="sj-alert sj-alert--danger sj-domain-conflict" role="alert">
							{#if conflict.kind === 'invalid'}
								<span>{t('admin.dns_review.invalid_domain')}</span>
							{:else}
								<span>{conflict.source === 'skip' ? t('admin.dns_review.duplicate_skip') : t('admin.dns_review.conflict_from_enforce')}</span>
								<a class="sj-domain-conflict-link" href={locateHref('skip', conflict)} onclick={(e) => { e.preventDefault(); void locateConflict(conflict); }}>{t('admin.dns_review.locate_record')}</a>
							{/if}
						</div>
					{/if}
					{#if tlsPolicy.skip_domains.length === 0}
						<p class="sj-hint">No skip domains</p>
					{:else}
						<div class="sj-tls-tags" id="tls-skip-list">
							{#each tlsPolicy.skip_domains as d, i (d + ':' + i)}
								<span id={tagAnchorId('skip', i)} class="sj-tls-tag" tabindex="-1" class:sj-tls-tag--conflict={isConflicted(enforceConflict, 'skip', d) || isConflicted(skipConflict, 'skip', d)}>
									<Tag label={d} onremove={canWriteTLS ? () => removeSkipDomain(i) : undefined} />
								</span>
							{/each}
						</div>
					{/if}
				</div>

				<div class="sj-tls-section">
					<span class="sj-tls-label">Auto-discovered</span>
					<Card>
						{#snippet children()}
							<p class="sj-hint">via MTA-STS enforce: (none)</p>
							<p class="sj-hint">via DANE: (none)</p>
						{/snippet}
					</Card>
				</div>

				<div class="sj-tls-save-row">
					<Button variant="primary" size="sm" onclick={saveTLSPolicy} disabled={tlsPolicySaving || !canWriteTLS}>
						{tlsPolicySaving ? 'Saving...' : 'Save Policy'}
					</Button>
					{#if tlsPolicySaved}
						<Badge variant="success" label="Saved" />
					{/if}
				</div>
			{:else if tlsPolicyError}
				<Button variant="secondary" size="sm" onclick={loadTLSPolicy}>{t('common.retry')}</Button>
			{/if}
		{/snippet}
	</Card>

	{#if health}
		{@const h = health}
		<Card>
			{#snippet children()}
				<div class="sj-dns-health-head">
					<span class="sj-dns-health-title">DNS Health Check</span>
					{#if h.allPass}
						<Badge variant="success" label="All Pass" />
					{:else}
						<Badge variant="danger" label="Issues Found" />
					{/if}
				</div>
				<table class="sj-table">
					<thead><tr><th>Type</th><th>Name</th><th>Status</th><th>Value / Expected</th></tr></thead>
					<tbody>
						{#each h.checks as c, i (c.type + c.name + i)}
							<tr>
								<td>{c.type}</td>
								<td>{c.name}</td>
								<td><Badge variant={c.status === 'pass' ? 'success' : c.status === 'warn' ? 'warning' : 'danger'} label={c.status} /></td>
								<td class="sj-mono sj-text-xs">{c.value || c.expected || '—'}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			{/snippet}
		</Card>
	{/if}
</div>

<style>
	.sj-dns-page {
		max-width: 980px;
	}

	.sj-page-head {
		display: flex;
		align-items: flex-start;
		gap: 12px;
		margin-bottom: 16px;
	}
	.sj-page-head h1 {
		margin: 0;
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		color: var(--text-primary);
	}

	.sj-alert {
		padding: 8px 12px;
		border-radius: var(--radius-sm);
		margin-bottom: 12px;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
	}
	.sj-alert--danger {
		background: var(--danger-bg);
		color: var(--danger-fg);
		border: 1px solid var(--danger-fg);
	}
	.sj-alert--warning {
		background: var(--warning-bg);
		color: var(--warning-fg);
		border: 1px solid var(--warning-fg);
	}

	.sj-search-bar {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: var(--space-2);
		margin-bottom: var(--space-4);
	}
	.sj-domain-field {
		flex: 1 1 16rem;
		min-width: 0;
	}
	.sj-domain-label {
		display: block;
		margin-bottom: var(--space-1);
		font-size: var(--text-sm);
		font-weight: 600;
		color: var(--text-primary);
	}
	.sj-domain-field :global(.sj-input) {
		width: 100%;
	}
	.sj-domain-actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.sj-dns-status {
		margin-bottom: var(--space-2);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.sj-dns-status-domain {
		font-family: var(--font-mono);
		overflow-wrap: anywhere;
		color: var(--text-primary);
	}

	.sj-dns-code {
		display: block;
		font-family: var(--font-mono);
		font-size: var(--text-sm);
		background: var(--surface-sunken);
		padding: 8px 12px;
		border-radius: var(--radius-sm);
		word-break: break-all;
		color: var(--text-primary);
	}

	.sj-dns-note {
		margin-top: 12px;
		font-size: var(--text-xs);
		color: var(--text-secondary);
		line-height: 1.6;
	}
	.sj-dns-note code {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		background: var(--surface-sunken);
		padding: 1px 4px;
		border-radius: 3px;
	}

	.sj-dns-guide {
		font-size: var(--text-sm);
		line-height: 1.6;
	}
	.sj-dns-guide ol {
		padding-left: 20px;
		margin: 0;
	}
	.sj-dns-guide code {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		background: var(--surface-sunken);
		padding: 1px 4px;
		border-radius: 3px;
	}

	.sj-tls-section {
		margin-bottom: 16px;
	}
	.sj-tls-label {
		font-weight: 600;
		display: block;
		margin-bottom: 4px;
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.sj-tls-options {
		display: flex;
		gap: 24px;
	}
	.sj-tls-add-row {
		display: flex;
		gap: 8px;
		margin-bottom: 8px;
	}
	.sj-tls-tags {
		display: flex;
		flex-wrap: wrap;
		gap: 4px;
	}
	.sj-tls-save-row {
		display: flex;
		align-items: center;
		gap: 12px;
	}

	.sj-dns-health-head {
		display: flex;
		align-items: center;
		gap: 8px;
		margin-bottom: 12px;
	}
	.sj-dns-health-title {
		font-weight: 600;
		font-size: var(--text-md);
	}

	.sj-table {
		width: 100%;
		border-collapse: collapse;
		font-size: var(--text-sm);
	}
	.sj-table th {
		text-align: left;
		padding: 8px 12px;
		font-size: var(--text-2xs);
		letter-spacing: var(--tracking-caps);
		text-transform: uppercase;
		color: var(--text-caption);
		font-weight: 600;
		border-bottom: 1px solid var(--border-default);
	}
	.sj-table td {
		padding: 8px 12px;
		border-bottom: 1px solid var(--border-subtle);
	}

	.sj-mono {
		font-family: var(--font-mono);
	}
	.sj-text-xs {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
	.sj-hint {
		font-size: var(--text-xs);
		color: var(--text-caption);
		margin: 0;
	}
	.sj-pqc-hint {
		font-size: var(--text-sm);
		color: var(--text-caption);
		margin: var(--space-1) 0 0;
	}
	.sj-tls-readonly {
		margin: 0 0 var(--space-3);
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.sj-domain-conflict {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	.sj-domain-conflict-link {
		color: inherit;
		font-weight: 600;
	}
	.sj-tls-tag {
		display: inline-flex;
	}
	.sj-tls-tag:focus,
	.sj-tls-tag:focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: var(--space-1);
		border-radius: var(--radius-sm);
	}
	.sj-tls-tag--conflict {
		outline: 2px solid var(--danger-fg);
		outline-offset: var(--space-1);
		border-radius: var(--radius-sm);
	}

	@media (max-width: 32rem) {
		.sj-search-bar {
			align-items: stretch;
		}
		.sj-domain-field {
			flex-basis: 100%;
		}
		.sj-domain-actions {
			width: 100%;
		}
	}

	@media (forced-colors: active) {
		.sj-tls-tag:focus,
		.sj-tls-tag:focus-visible,
		.sj-tls-tag--conflict {
			outline-color: Highlight;
		}
	}
</style>
