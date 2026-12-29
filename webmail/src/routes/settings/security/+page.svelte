<svelte:options runes={true} />

<script lang="ts">
	import { tick, untrack } from 'svelte';
	import { SvelteDate, SvelteSet } from 'svelte/reactivity';
	import { goto } from '$app/navigation';
	import { formatDate, locale, localeCode, t } from '$lib/i18n';
	import { parseError } from '$lib/errors';
	import { logger } from '$lib/logger';
	import { httpRequest } from '$lib/http';
	import { setupTOTP, confirmTOTP, beginTOTPRemoval, removeTOTP, generateBackupCodes, ReauthRequiredError, fetchPasskeyCredentials, user, authIdentity, authGeneration } from '$lib/stores/auth';
	import MfaReauthHandoff, { type ReauthProofMethod } from '$lib/components/MfaReauthHandoff.svelte';
	import { Card, Tabs, type TabItem, Button, Input, Badge, Progress, Dialog, showToast, Toast, EmptyState } from '$lib/components/ui';
	import CertStatusCard, { type CertStatus } from '$lib/components/CertStatusCard.svelte';
	import { createSettingsResource } from '$lib/composables/settings-resource.svelte';
	import SecurityBootstrap from './SecurityBootstrap.svelte';
	import {
		deviceName, scoreSection, trustLabel, validDevices, validHistory, validScore, validSessions,
		type Device, type FailedDistinct, type SecurityScore, type Session, type SignInsResponse
	} from './overview';

	interface SmimeCert {
		id: string;
		label: string;
		isDefault: boolean;
		issuedAt: string;
		expiresAt: string;
	}

	// ── New interfaces for sign-in activity (Task 12) ──

	interface SignIn {
		id: number | string;
		success: boolean;
		current?: boolean;
		cluster?: boolean;
		newGeo?: boolean;
		device?: string;
		location?: string;
		occurred_at?: string;
		client?: string;
		authMethod?: string;
	}

	// ── Props (injectable for test isolation) ──
	// ponytail: prop injection pattern — real flow uses onMount; tests inject data directly.
	interface Props {
		initialSignIns?: SignIn[];
		signInsLoading?: boolean;
		signInsError?: boolean;
		signInsTotal?: number;
		failedDistinct?: FailedDistinct;
		initialSessions?: Session[];
		secureOpen?: boolean;
		secureListError?: boolean;
		initialTab?: string;
		initialLoading?: boolean;
	}

	let {
		initialSignIns,
		signInsLoading: initSignInsLoading = false,
		signInsError: initSignInsError = false,
		signInsTotal: initSignInsTotal,
		failedDistinct: initFailedDistinct,
		initialSessions,
		secureOpen: initSecureOpen = false,
		secureListError: initSecureListError = false,
		initialTab,
		initialLoading = true,
	}: Props = $props();

	const accountIdentity = $derived($user ? authIdentity($user) : null);
	// Initial injected rows let a view render synchronously. A network read
	// or action always requires a successful bootstrap for the current scope.

	let devices: Device[] = $state([]);
	let score: SecurityScore | null = $state(null);
	const scope = $derived({ identity: accountIdentity, generation: $authGeneration });
	type Section = 'devices' | 'score' | 'account' | 'passkeys' | 'history' |
		'sessions' | 'preview' | 'smime' | 'contacts' | 'certificate';
	let phases = $state<Partial<Record<Section, 'pending' | 'retrying' | 'failed' | 'ready'>>>({});
	const revisions: Partial<Record<Section, number>> = {};

	function reading(section: Section) {
		return phases[section] === 'pending' || phases[section] === 'retrying';
	}

	function retryVisible(section: Section) {
		return phases[section] === 'failed' || phases[section] === 'retrying';
	}

	type Admission = { scope: typeof scope; signal: AbortSignal };
	let admission = $state.raw<Admission | null>(null);
	let unavailable = $state.raw<typeof scope | null>(null);
	const admitted = $derived(!!admission && admission.scope === scope && !admission.signal.aborted);
	const loading = $derived(initialLoading && !admitted && unavailable !== scope);

	let activeTab = $state(untrack(() => initialTab ?? 'devices'));

	// ── Route resources (WP5 completion): every load and action on this page
	// runs through the shared settings-resource composable or the $lib/http
	// seam (timeout/abort/401 handling, typed/display-safe errors) — no
	// hand-rolled fetch + res.ok chain remains. The possession/MFA arms keep
	// their stores/auth seam; the two FormData uploads call httpRequest
	// directly (the composable's save encodes JSON bodies) and secure-account
	// accepts its terminal 401 via the seam's allowStatuses.
	interface DevicesResponse {
		devices?: Device[];
	}
	interface MeResponse {
		email?: string;
		totp_enabled?: boolean;
	}
	interface SessionsResponse {
		sessions?: Session[];
	}
	interface SmimeCertsResponse {
		certs?: SmimeCert[];
	}
	interface ContactCertsResponse {
		certs?: ContactCert[];
	}
	// onLoadError preserves the pre-migration display text ("HTTP <status>")
	// for the two loaders whose message is rendered inline.
	const onLoadError = (res: Response): string => `HTTP ${res.status}`;
	const devicesRes = createSettingsResource<DevicesResponse>({
		load: { url: '/api/user/devices', method: 'GET' },
	});
	const scoreRes = createSettingsResource<SecurityScore | null>({
		load: { url: '/api/user/security-score', method: 'GET' },
	});
	const meRes = createSettingsResource<MeResponse>({
		load: { url: '/auth/me', method: 'GET' },
	});
	const signinsRes = createSettingsResource<SignInsResponse>({
		load: { url: '/api/user/login-history', method: 'GET' },
	});
	// Separate instances: the sessions list and the secure-dialog list are
	// independent surfaces (supersede in one must not cancel the other).
	const sessionsRes = createSettingsResource<SessionsResponse>({
		load: { url: '/api/user/sessions', method: 'GET' },
	});
	const secureListRes = createSettingsResource<SessionsResponse>({
		load: { url: '/api/user/sessions', method: 'GET' },
	});
	const smimeRes = createSettingsResource<SmimeCertsResponse>({
		load: { url: '/auth/me/smime/certs', method: 'GET', onError: onLoadError },
	});
	const contactCertsRes = createSettingsResource<ContactCertsResponse>({
		load: { url: '/auth/me/smime/recipient-certs', method: 'GET', onError: onLoadError },
	});
	const certRes = createSettingsResource<CertStatus>({
		load: { url: '/api/user/cert-status', method: 'GET' },
	});

	const tabs = $derived<TabItem[]>([
		{ id: 'devices', label: t('security.tabs.devices') },
		{ id: 'history', label: t('security.tabs.history') },
		{ id: 'totp', label: t('security.tabs.authenticator') },
	]);

	let totpEnabled = $state<boolean | null>(null);
	let totpSetup = $state<{ secret: string; provisioningUri: string; enrollmentId?: string }>({ secret: '', provisioningUri: '' });
	let totpConfirmCode = $state('');
	let totpLoading = $state(false);
	let totpError = $state('');

	// ── Possession scheme v7 §3.1 method-aware re-auth handoff ──
	// Gated arms answer 403 reauth_required; the handoff mints the proof that
	// retries them. The offered methods are the account's ENROLLED proof
	// methods: a C1 account (totp enabled or an enrolled UV-capable passkey)
	// proves with WebAuthn-UV or a current TOTP code — the §3 possession
	// endpoints; the password challenge appears only for the C2/C3 password
	// step-up cohorts. The server stays the cohort authority: a mis-offered
	// proof is refused by the 403 contract and surfaces inline.
	type PendingReauthAction = { kind: 'setup' | 'confirm'; operation: 'totp.enroll' | 'totp.replace' } | { kind: 'recovery'; operation: 'recovery.regenerate' };
	let reauthOpen = $state(false);
	let pendingReauth = $state<PendingReauthAction | null>(null);
	let heldReauthToken = $state('');

	// An unavailable passkey read cannot prove that a password is eligible.
	let uvPasskeyEnrolled = $state<boolean | null>(null);

	// Auth-generation fencing (§3.1, r4 #10): pending ceremony/grant state and
	// returned secrets drop whenever the SESSION lifecycle moves — a new
	// session, a /auth/refresh rotation, an admission recovery that discovered
	// the shared cookie's token rotated under this page (bumped via the same
	// auth-generation retire path), impersonation, logout, reset — or checkAuth
	// observes a changed account identity. Identity-only fencing missed the
	// same-account case on this page: a refresh kept a held grant (dead —
	// grants bind the access JTI) and returned secrets alive across the
	// session boundary. Stale in-flight responses are refused before assigning
	// secrets/tokens. UX fence only — the server's tuple binding is the
	// enforcement.
	let mfaGeneration = 0;

	// Possession first, password fallback only for the C2/C3 cohorts:
	// webauthn_uv (UV passkey enrolled) and totp (enabled authenticator) are
	// the C1 methods; with neither enrolled the account lands in C2/C3 and
	// proves with its password.
	const reauthMethods = $derived.by(() => {
		const methods: ReauthProofMethod[] = [];
		if (uvPasskeyEnrolled) methods.push('webauthn_uv');
		if (totpEnabled) methods.push('totp');
		if (methods.length === 0 && uvPasskeyEnrolled === false && totpEnabled === false) methods.push('password');
		return methods;
	});

	// ── Recovery codes (regeneration is gated for EVERY account) ──
	let recoveryCodes: string[] = $state([]);
	let recoveryBusy = $state(false);
	let recoveryError = $state('');

	function openReauth(kind: PendingReauthAction) {
		pendingReauth = kind;
		// Any held proof is stale the moment the handoff opens: a fresh
		// re-authentication will mint a new single-use token.
		heldReauthToken = '';
		reauthOpen = true;
	}

	function cancelReauth() {
		reauthOpen = false;
		pendingReauth = null;
		heldReauthToken = '';
	}

	async function runSetup(reauthToken?: string) {
		// Returns the pending secret; the caller assigns it ONLY after its
		// generation check, so a late response never lands (§3.1 fencing).
		return setupTOTP(reauthToken);
	}

	async function runConfirm(reauthToken?: string) {
		// v7 §1.6: confirm references the setup-issued enrollment binding.
		await confirmTOTP(totpConfirmCode, { reauthToken, enrollmentId: totpSetup.enrollmentId });
	}

	async function runRegenerate(reauthToken?: string) {
		// Returns the codes; assigned by the caller after its generation check.
		return generateBackupCodes(reauthToken);
	}

	// The handoff delivered a freshly minted proof: hold it, close the form,
	// and retry the gated action through the same handlers, so their state
	// transitions and error arms stay authoritative (a stale-proof loop
	// reopens the handoff honestly — §4.3 retry-after-proof discipline).
	async function handleReauthProof(proof: { method: ReauthProofMethod; token: string }) {
		const gen = mfaGeneration;
		if (!pendingReauth) return;
		heldReauthToken = proof.token;
		reauthOpen = false;
		const action = pendingReauth;
		pendingReauth = null;
		if (gen !== mfaGeneration) return; // identity changed while proving
		if (action.kind === 'setup') {
			await handleSetupTOTP();
		} else if (action.kind === 'confirm') {
			// v7 §1.6 (r3 defect 8): the fresh proof's grant is UNBOUND — no
			// target_ref — so re-presenting the OLD enrollment id can never
			// satisfy the (grant, enrollment) tuple and would loop the handoff
			// forever. Restart SETUP with the fresh proof instead: the arm
			// stages a NEW pending secret and binds the grant to ITS enrollment
			// id; the user then confirms against the new binding with a fresh
			// code.
			totpConfirmCode = '';
			await handleSetupTOTP();
		} else {
			await handleRegenerateRecovery();
		}
	}

	// MFA de-enrollment step-up form: password + code (TOTP or recovery) and a
	// typed confirmation before the server will remove the factor.
	let totpRemoveOpen = $state(false);
	let totpRemovePassword = $state('');
	let totpRemoveCode = $state('');
	let totpRemoveConfirm = $state('');
	const totpRemoveReady = $derived(
		totpRemovePassword.length > 0 && totpRemoveCode.trim().length > 0 && totpRemoveConfirm === 'REMOVE'
	);

	let smimeCerts: SmimeCert[] = $state([]);
	const smimeLoading = $derived(reading('smime'));
	const smimeError = $derived(phases.smime === 'failed' ? smimeRes.error || t('security.certs.failed') : '');
	let smimeUploading = $state(false);
	let smimeUploadError = $state('');
	let smimeLabel = $state('');
	let smimeCertFile = $state<File | null>(null);
	let smimeKeyFile = $state<File | null>(null);
	let pendingDelete = $state<SmimeCert | null>(null);

	// ── Client cert status (Task E — mTLS cert shown as read-only security card) ──
	let certStatus = $state<CertStatus | undefined>(undefined);
	const certLoading = $derived(reading('certificate'));
	const certError = $derived(phases.certificate === 'failed');

	// ── Task 12 state ──

	// Sign-ins — mutable; seeded from props for test injection, updated by loadSignIns in real use.
	// ponytail: $derived for prop-seed; separate $state for mutations avoids Svelte 5 prop-capture warnings.
	let _signIns: SignIn[] = $state([]);
	const _signInsLoading = $derived(reading('history'));
	const _signInsError = $derived(phases.history === 'failed');
	let _total = $state(0);
	let _failedDistinct = $state<FailedDistinct | null>(null);
	let failedOnly = $state(false);

	// Derived from props OR live fetch result (props win when provided — test isolation)
	const signIns = $derived(initialSignIns !== undefined ? initialSignIns : _signIns);
	const signInsLoading = $derived(initialSignIns === undefined && !initSignInsError &&
		(initSignInsLoading || _signInsLoading || !admitted));
	const signInsError = $derived(initSignInsError || _signInsError);
	const total = $derived(initSignInsTotal !== undefined ? initSignInsTotal : (_total || signIns.length));
	const failedDistinct = $derived(initFailedDistinct !== undefined ? initFailedDistinct : _failedDistinct);

	// Sessions
	let _sessions: Session[] = $state([]);
	const sessions = $derived(initialSessions !== undefined ? initialSessions : _sessions);
	const sessionsKnown = $derived(initialSessions !== undefined || phases.sessions === 'ready');
	let revoking = $state(false);

	// Dialogs
	let showRevoke = $state(false);
	let revokeTarget = $state<Session | null>(null);
	let showRevokeAll = $state(false);
	let showSecure = $state(false);
	let secureToken = $state('');
	let secureCommitting = $state(false);
	let secureError = $state(false);
	const secureListLoading = $derived(!initSecureListError && (reading('preview') || !phases.preview));
	const secureListError = $derived(initSecureListError || phases.preview === 'failed');
	const canSecure = $derived(admitted && secureToken === 'SECURE' && phases.preview === 'ready' &&
		!secureListError && !secureCommitting);
	const confirmationId = $props.id();
	let revocableSessions: Session[] = $state([]);

	// Open secure dialog immediately if prop says so (test injection)
	$effect(() => {
		if (initSecureOpen) showSecure = true;
	});

	// Aria-live region
	let liveMessage = $state('');

	const dateTime = $derived.by(() => {
		void $locale;
		return new Intl.DateTimeFormat(localeCode(), { dateStyle: 'medium', timeStyle: 'short', hour12: false });
	});

	function fmtTime(value?: string): string {
		const instant = value ? Date.parse(value) : NaN;
		return Number.isFinite(instant) ? dateTime.format(instant) : t('security.devices.unknown');
	}

	function readableMethod(category: 'client' | 'authMethod', value?: string) {
		if (!value?.trim()) return '';
		const key = 'security.' + category + '.' + value;
		const translated = t(key);
		return translated === key ? value : translated;
	}

	let overviewTitle: HTMLHeadingElement | undefined = $state();
	let recoveryTitle: HTMLHeadingElement | undefined = $state();

	async function review(section: NonNullable<ReturnType<typeof scoreSection>>) {
		activeTab = section === 'devices' || section === 'history' ? section : 'totp';
		await tick();
		(section === 'recovery' ? recoveryTitle : overviewTitle)?.focus();
	}

	// Contacts' certificates state (SP1 Phase 6)
	interface ContactCert {
		id: number;
		email: string;
		label: string;
		source: 'harvested' | 'imported';
		notBefore: string;
		notAfter: string;
		fingerprint: string;
		isEncryptCapable: boolean;
	}

	let contactCerts: ContactCert[] = $state([]);
	const contactCertsLoading = $derived(reading('contacts'));
	const contactCertsError = $derived(phases.contacts === 'failed' ? contactCertsRes.error || t('security.certs.failed') : '');
	let contactCertImporting = $state(false);
	let contactCertImportError = $state('');
	let contactCertLabel = $state('');
	let contactCertFile = $state<File | null>(null);
	let pendingDeleteContact = $state<ContactCert | null>(null);

	function isExpiredContact(c: ContactCert): boolean {
		return new SvelteDate(c.notAfter) < new SvelteDate();
	}

	function isExpiringSoonContact(c: ContactCert): boolean {
		const d = new SvelteDate(c.notAfter);
		const now = new SvelteDate();
		return d > now && d.getTime() - now.getTime() < 30 * 86400 * 1000;
	}

	function loadContactCerts() {
		return readSection('contacts', signal => contactCertsRes.load({ signal }), data => {
			if (!Array.isArray(data.certs) ||
				!data.certs.every(cert => Number.isSafeInteger(cert?.id) && cert.id > 0) ||
				new SvelteSet(data.certs.map(cert => cert.id)).size !== data.certs.length) return false;
			contactCerts = data.certs;
			return true;
		});
	}

	async function handleImportContactCert() {
		const access = admission;
		if (!isCurrent(access) || !contactCertFile || contactCertImporting) return;
		contactCertImporting = true;
		contactCertImportError = '';
		try {
			const form = new FormData();
			form.append('cert', contactCertFile);
			if (contactCertLabel.trim()) form.append('label', contactCertLabel.trim());
			await httpRequest('/auth/me/smime/recipient-certs', {
				method: 'POST', signal: access.signal,
				body: form,
				onError: async (res) => {
					let msg = t('settings.contacts_certs.import_error');
					try {
						const b = await res.json();
						if (b?.error) msg = b.error;
					} catch { /* ignore */ }
					return msg;
				},
			});
			if (!isCurrent(access)) return;
			contactCertLabel = '';
			contactCertFile = null;
			await loadContactCerts();
			if (isCurrent(access)) showToast(t('settings.contacts_certs.import_btn'));
		} catch (e) {
			if (isCurrent(access)) contactCertImportError = parseError(e).message || t('settings.contacts_certs.import_error');
		} finally {
			if (isCurrent(access)) contactCertImporting = false;
		}
	}

	async function confirmDeleteContactCert() {
		const c = pendingDeleteContact;
		const access = admission;
		if (!isCurrent(access) || !c) return;
		pendingDeleteContact = null;
		const result = await contactCertsRes.save({
			url: `/auth/me/smime/recipient-certs/${c.id}`, method: 'DELETE',
		});
		if (!isCurrent(access)) return;
		if (result.ok) {
			await loadContactCerts();
			if (isCurrent(access)) showToast(t('settings.contacts_certs.delete'));
		} else {
			logger.error('contacts-certs: delete failed', contactCertsRes.saveError);
		}
	}

	function isExpired(expiresAt: string): boolean {
		return new SvelteDate(expiresAt) < new SvelteDate();
	}

	// ── Task 12 async actions ──

	// append=true keeps the existing rows and fetches the next page at offset=count
	// (the /user/login-history endpoint pages on limit+offset); false re-fetches page 0.
	function loadSignIns(append = false) {
		const offset = append ? _signIns.length : 0;
		const params = new URLSearchParams({ limit: '200', offset: String(offset) });
		if (failedOnly) params.set('outcome', 'failed');
		return readSection('history', signal =>
			signinsRes.load({ url: '/api/user/login-history?' + params, signal }), data => {
			if (!validHistory(data) || (data.items.length === 0 && data.total > offset)
				|| (failedOnly && data.items.some(item => item.success))) return false;
			const mapped = data.items.map(e => ({
				id: e.id,
				success: e.success,
				current: e.current,
				cluster: e.cluster,
				newGeo: e.new_geo,
				device: e.device_name,
				location: e.location,
				occurred_at: e.occurred_at,
				client: e.client,
				authMethod: e.auth_method,
			}));
			_signIns = append ? [..._signIns, ...mapped] : mapped;
			_total = data.total;
			_failedDistinct = data.failed_distinct;
			return true;
		});
	}

	function loadSessions() {
		if (reading('sessions')) return;
		return readSection('sessions', signal => sessionsRes.load({ signal }), data => {
			if (!validSessions(data.sessions)) return false;
			_sessions = data.sessions;
			return true;
		});
	}

	function confirmRevoke(s: Session) {
		if (revoking) return;
		revokeTarget = s;
		showRevoke = true;
	}

	async function revoke(target: Session | null) {
		const access = admission;
		if (!isCurrent(access) || revoking || secureCommitting) return;
		if (target ? !showRevoke || revokeTarget !== target : !showRevokeAll) return;
		revoking = true;
		showRevoke = false;
		showRevokeAll = false;
		revokeTarget = null;
		try {
			const result = await sessionsRes.save<{ status?: unknown }>({
				url: target ? '/api/user/sessions/' + encodeURIComponent(target.id) : '/api/user/sessions/revoke-all',
				method: target ? 'DELETE' : 'POST',
				parse: 'json',
				signal: access.signal
			});
			if (!isCurrent(access)) return;
			if (!result.ok || result.data?.status !== (target ? 'revoked' : 'revoked-all')) {
				showToast(t(target ? 'security.sessions.revokeError' : 'security.sessions.revokeAllError'), { variant: 'danger' });
				return;
			}
			if (!target || target.current) {
				window.location.replace('/?reason=session_revoked');
				return;
			}
			const device = target.device?.trim() || t('security.signins.unknownDevice');
			liveMessage = t('security.sessions.revokedAnnounce', { device });
			showToast(t('security.sessions.revokedToast', { device }));
			await loadSessions();
		} finally {
			if (isCurrent(access)) revoking = false;
		}
	}

	function loadPreview() {
		if (!showSecure || secureCommitting || initSecureListError || reading('preview')) return;
		return readSection('preview', signal => secureListRes.load({ signal }), data => {
			if (!validSessions(data.sessions)) return false;
			revocableSessions = data.sessions.filter(s => !s.current);
			return true;
		});
	}

	function closeSecureDialog() {
		if (secureCommitting) return;
		showSecure = false;
		secureToken = '';
		secureError = false;
		revocableSessions = [];
		revisions.preview = (revisions.preview ?? 0) + 1;
		delete phases.preview;
		secureListRes.cleanup();
	}

	function openSecureDialog() {
		if (showSecure || secureCommitting || revoking) return;
		showSecure = true;
		secureToken = '';
		secureError = false;
		void loadPreview();
	}

	async function secureAccount() {
		const access = admission;
		if (!isCurrent(access) || !showSecure || !canSecure || revoking) return;
		secureCommitting = true;
		secureError = false;
		try {
			// Only this endpoint treats 401 as a terminal acknowledgement.
			await httpRequest('/api/user/sign-ins/secure-account', {
				method: 'POST', allowStatuses: [401], signal: access.signal
			});
			if (!isCurrent(access)) return;
			liveMessage = t('security.secured_announce');
			showToast(t('security.secured_toast'));
			void goto('/?secured=1');
		} catch {
			if (isCurrent(access)) secureError = true;
		} finally {
			if (isCurrent(access)) secureCommitting = false;
		}
	}

	// ── Legacy async ──

	function loadCertStatus() {
		if (reading('certificate')) return;
		return readSection('certificate', signal => certRes.load({ signal }), data => {
			if (!['valid', 'expiring', 'expired', 'none'].includes(data.status)) return false;
			certStatus = data;
			return true;
		});
	}

	function loadSmimeCerts() {
		return readSection('smime', signal => smimeRes.load({ signal }), data => {
			if (!Array.isArray(data.certs) ||
				!data.certs.every(cert => typeof cert?.id === 'string' && cert.id.trim()) ||
				new SvelteSet(data.certs.map(cert => cert.id)).size !== data.certs.length) return false;
			smimeCerts = data.certs;
			return true;
		});
	}

	async function handleSmimeUpload() {
		const access = admission;
		if (!isCurrent(access) || smimeUploading || !smimeCertFile || !smimeKeyFile || !smimeLabel.trim()) return;
		smimeUploading = true;
		smimeUploadError = '';
		try {
			const form = new FormData();
			form.append('label', smimeLabel.trim());
			form.append('cert', smimeCertFile);
			form.append('key', smimeKeyFile);
			await httpRequest('/auth/me/smime/certs', {
				method: 'POST', signal: access.signal,
				body: form,
				onError: async (res) => {
					let msg = t('settings.smime.upload_error');
					try {
						const body = await res.json();
						if (body?.detail) msg = body.detail;
					} catch { /* ignore */ }
					return msg;
				},
			});
			if (!isCurrent(access)) return;
			smimeLabel = '';
			smimeCertFile = null;
			smimeKeyFile = null;
			await loadSmimeCerts();
			if (isCurrent(access)) showToast(t('settings.smime.upload_btn') + ' — ' + t('settings.smime.title'));
		} catch (e) {
			if (isCurrent(access)) smimeUploadError = parseError(e).message || t('settings.smime.upload_error');
		} finally {
			if (isCurrent(access)) smimeUploading = false;
		}
	}

	async function handleSetDefault(cert: SmimeCert) {
		const access = admission;
		if (!isCurrent(access)) return;
		const result = await smimeRes.save({
			url: `/auth/me/smime/certs/${cert.id}/default`, method: 'POST',
		});
		if (!isCurrent(access)) return;
		if (result.ok) {
			await loadSmimeCerts();
			if (isCurrent(access)) showToast(t('settings.smime.set_default'));
		} else {
			logger.error('settings/security: failed to set default S/MIME cert', smimeRes.saveError);
		}
	}

	function requestDeleteCert(cert: SmimeCert) {
		pendingDelete = cert;
	}

	async function confirmDeleteCert() {
		const cert = pendingDelete;
		const access = admission;
		if (!isCurrent(access) || !cert) return;
		pendingDelete = null;
		const result = await smimeRes.save({
			url: `/auth/me/smime/certs/${cert.id}`, method: 'DELETE',
		});
		if (!isCurrent(access)) return;
		if (result.ok) {
			await loadSmimeCerts();
			if (isCurrent(access)) showToast(t('settings.smime.delete'));
		} else {
			logger.error('settings/security: failed to delete S/MIME cert', smimeRes.saveError);
		}
	}

	async function handleSetupTOTP() {
		// Generation fencing: a response landing after an account identity
		// change (or unmount) must not assign the pending secret (§3.1).
		if (!admitted || totpEnabled === null || totpLoading || recoveryBusy || reauthOpen || !reauthMethods.length) return;
		const gen = mfaGeneration;
		totpLoading = true;
		totpError = '';
		try {
			const details = await runSetup(heldReauthToken || undefined);
			if (gen !== mfaGeneration) return;
			totpSetup = details;
		} catch (e) {
			if (gen !== mfaGeneration) return;
			if (e instanceof ReauthRequiredError) {
				// A fresh proof is required before the server will mint the
				// pending secret: totp.replace over an enabled authenticator,
				// totp.enroll for the first one (§1.3).
				totpLoading = false;
				openReauth({ kind: 'setup', operation: totpEnabled ? 'totp.replace' : 'totp.enroll' });
				return;
			}
			heldReauthToken = '';
			totpError = 'settings.authenticator.setup_failed';
		} finally {
			if (gen === mfaGeneration) totpLoading = false;
		}
	}

	async function handleConfirmTOTP() {
		if (!admitted || !totpSetup.secret || totpConfirmCode.length < 6 || totpLoading || reauthOpen) return;
		const gen = mfaGeneration;
		totpLoading = true;
		totpError = '';
		try {
			await runConfirm(heldReauthToken || undefined);
			if (gen !== mfaGeneration) return;
			totpEnabled = true;
			totpSetup = { secret: '', provisioningUri: '' };
			totpConfirmCode = '';
			heldReauthToken = '';
			showToast(t('settings.authenticator.enabled'));
		} catch (e) {
			if (gen !== mfaGeneration) return;
			if (e instanceof ReauthRequiredError) {
				// The re-auth proof is missing, stale, or was already consumed:
				// surface the challenge handoff instead of a bare failure. The
				// delivered proof RESTARTS SETUP (v7 §1.6, r3 defect 8) — the
				// fresh grant is unbound, so the stale (grant, enrollment)
				// pairing can never confirm.
				totpLoading = false;
				totpSetup = { secret: '', provisioningUri: '' };
				totpConfirmCode = '';
				openReauth({ kind: 'confirm', operation: totpEnabled ? 'totp.replace' : 'totp.enroll' });
				return;
			}
			totpError = 'security.authenticator.invalid';
		} finally {
			if (gen === mfaGeneration) totpLoading = false;
		}
	}

	async function handleRegenerateRecovery() {
		if (!admitted || recoveryBusy || reauthOpen || totpLoading || totpSetup.secret || totpRemoveOpen || !reauthMethods.length) return;
		const gen = mfaGeneration;
		recoveryBusy = true;
		recoveryError = '';
		try {
			const codes = await runRegenerate(heldReauthToken || undefined);
			if (gen !== mfaGeneration) return;
			recoveryCodes = codes;
			heldReauthToken = '';
			showToast(t('security.recovery.generated'));
		} catch (e) {
			if (gen !== mfaGeneration) return;
			if (e instanceof ReauthRequiredError) {
				// Regeneration replaces every recovery code, so it is gated for
				// every account: offer the challenge handoff.
				recoveryBusy = false;
				openReauth({ kind: 'recovery', operation: 'recovery.regenerate' });
				return;
			}
			heldReauthToken = '';
			recoveryError = 'security.recovery.error';
		} finally {
			if (gen === mfaGeneration) recoveryBusy = false;
		}
	}

	function clearRemoval() {
		totpRemovePassword = '';
		totpRemoveCode = '';
		totpRemoveConfirm = '';
		totpError = '';
		totpRemoveOpen = false;
	}

	function handleRemoveTOTP() {
		if (!admitted || totpEnabled !== true || totpLoading || totpRemoveOpen || recoveryBusy || reauthOpen) return;
		clearRemoval();
		totpRemoveOpen = true;
	}

	async function handleConfirmRemoveTOTP() {
		if (!admitted || !totpRemoveReady || !totpRemoveOpen || totpLoading || totpEnabled !== true) return;
		const gen = mfaGeneration;
		totpLoading = true;
		totpError = '';
		try {
			// Step-up first (password + TOTP/recovery code), then the typed-
			// confirmation removal; the server removes factor + recovery codes
			// in one serialized transaction.
			const stepUp = await beginTOTPRemoval(totpRemovePassword, totpRemoveCode.trim());
			if (gen !== mfaGeneration) return;
			await removeTOTP(stepUp.stepUpToken);
			if (gen !== mfaGeneration) return;
			totpEnabled = false;
			recoveryCodes = [];
			recoveryError = '';
			clearRemoval();
			showToast(t('settings.authenticator.disabled'));
		} catch {
			if (gen === mfaGeneration) totpError = 'security.authenticator.remove_failed';
		} finally {
			if (gen === mfaGeneration) totpLoading = false;
		}
	}

	function isCurrent(access: Admission | null): access is Admission {
		return !!access && admission === access && access.scope === scope && !access.signal.aborted;
	}

	// The resource cancels a superseded fetch. Also fence the page-level
	// projection, including reads whose transport cannot itself be cancelled.
	async function readSection<T>(
		section: Section, read: (signal: AbortSignal) => Promise<T | null>, publish: (data: T) => boolean
	) {
		const access = admission;
		if (!isCurrent(access)) return;
		const revision = (revisions[section] ?? 0) + 1;
		revisions[section] = revision;
		phases[section] = retryVisible(section) ? 'retrying' : 'pending';
		const data = await read(access.signal).catch(() => null);
		if (!isCurrent(access) || revisions[section] !== revision) return;
		phases[section] = data != null && publish(data) ? 'ready' : 'failed';
	}

	function loadDevices() {
		if (reading('devices')) return;
		return readSection('devices', signal => devicesRes.load({ signal }), data => {
			if (!validDevices(data.devices)) return false;
			devices = data.devices;
			return true;
		});
	}

	function loadScore() {
		if (reading('score')) return;
		return readSection('score', signal => scoreRes.load({ signal }), data => {
			if (!validScore(data)) return false;
			score = data;
			return true;
		});
	}

	function loadAccount() {
		if (reading('account')) return;
		return readSection('account', signal => meRes.load({ signal }), data => {
			if (typeof data.totp_enabled !== 'boolean' ||
				($user && data.email !== undefined && data.email !== $user.email)) return false;
			totpEnabled = data.totp_enabled;
			return true;
		});
	}

	function loadPasskeys() {
		if (reading('passkeys')) return;
		return readSection('passkeys', () => fetchPasskeyCredentials({ requireList: true }), data => {
			if (!Array.isArray(data)) return false;
			uvPasskeyEnrolled = data.some(c => c.uv_capable === true);
			return true;
		});
	}

	function resetOverview() {
		admission = null;
		unavailable = null;
		for (const resource of [devicesRes, scoreRes, meRes, signinsRes, sessionsRes,
			secureListRes, smimeRes, contactCertsRes, certRes]) resource.cleanup();
		phases = {};
		devices = [];
		score = null;
		_signIns = [];
		_total = 0;
		_failedDistinct = null;
		failedOnly = false;
		_sessions = [];
		liveMessage = '';
		revokeTarget = null;
		showRevoke = false;
		showRevokeAll = false;
		revoking = false;
		secureCommitting = false;
		closeSecureDialog();
		smimeCerts = [];
		contactCerts = [];
		certStatus = undefined;
		pendingDelete = null;
		pendingDeleteContact = null;
		smimeLabel = '';
		smimeCertFile = null;
		smimeKeyFile = null;
		smimeUploading = false;
		smimeUploadError = '';
		contactCertLabel = '';
		contactCertFile = null;
		contactCertImporting = false;
		contactCertImportError = '';
	}

	function startReads(signal: AbortSignal) {
		if (signal.aborted) return;
		admission = { scope, signal };
		void loadDevices();
		void loadScore();
		void loadAccount();
		void loadPasskeys();
		if (initialSignIns === undefined && !initSignInsError && !initSignInsLoading) void loadSignIns();
		if (initialSessions === undefined) void loadSessions();
		if (showSecure) void loadPreview();
		void loadSmimeCerts();
		void loadContactCerts();
		void loadCertStatus();
	}

	// A pre-effect runs synchronously. Declare all state it clears first.
	$effect.pre(() => {
		void scope;
		mfaGeneration += 1;
		heldReauthToken = '';
		reauthOpen = false;
		pendingReauth = null;
		totpSetup = { secret: '', provisioningUri: '' };
		totpConfirmCode = '';
		totpLoading = false;
		totpEnabled = null;
		clearRemoval();
		recoveryCodes = [];
		recoveryBusy = false;
		recoveryError = '';
		uvPasskeyEnrolled = null;
		return () => {
			mfaGeneration += 1;
			resetOverview();
		};
	});
</script>

{#key scope}
	<SecurityBootstrap start={startReads} unavailable={() => { unavailable = scope; }} />
{/key}

{#snippet unavailableRead(message: string, retry: () => void, detail = '', pending = '')}
	<div role={pending ? 'status' : 'alert'} class="sj-error-bed" class:sj-retrying={!!pending}>
		<div>
			<span>{pending || message}</span>
			{#if !pending && detail}<div>{detail}</div>{/if}
		</div>
		<Button variant="secondary" size="sm" onclick={retry} disabled={!!pending}>{t('common.retry')}</Button>
	</div>
{/snippet}

<!-- Visually-hidden aria-live region for async outcomes (D-F) -->
<div data-testid="security-live" class="visually-hidden" aria-live="polite" aria-atomic="true">{liveMessage}</div>

<div class="sj-security-page">
	<h1 class="sj-page-title">{t('settings.security')}</h1>

	{#if loading}
		<p class="sj-loading" role="status">{t('common.loading')}</p>
	{:else if unavailable === scope}
		<p class="sj-error" role="alert">{t('security.session_unavailable')}</p>
	{:else}
		{#if retryVisible('score')}
			{@render unavailableRead(t('security.score.failed'), loadScore, scoreRes.error,
				reading('score') ? t('security.score.loading') : '')}
		{:else if phases.score === 'ready' && score}
			<Card title={t('security.score.title')}>
				<div class="sj-score-layout">
					<div class="sj-score-value">
						<strong>{score.score} / 100</strong>
						<Progress value={score.score} max={100} label={t('security.score.title')} />
					</div>
					<ul class="sj-score-checks">
						{#each score.checks as check, i (`${check.name}-${i}`)}
							{@const section = scoreSection(check.name)}
							<li class="sj-check-row">
								<span class="sj-check-name">{section ? t('security.score.' + section) : check.name}</span>
								<Badge variant={check.pass ? 'success' : 'danger'} label={t(check.pass ? 'security.check.passed' : 'security.check.needs_attention')} />
								{#if !check.pass && section}
									<button type="button" class="sj-link-btn" onclick={() => review(section)}>
										{t('security.score.review_' + section)}
									</button>
								{/if}
							</li>
						{/each}
					</ul>
				</div>
			</Card>
		{:else}
			<p class="sj-loading" role="status">{t('security.score.loading')}</p>
		{/if}

		<Tabs items={tabs} active={activeTab} onChange={(id) => activeTab = id} />

		{#if activeTab === 'devices'}
			<h2 class="sj-section-title" tabindex="-1" bind:this={overviewTitle}>{t('security.devices.heading')}</h2>
			{#if retryVisible('devices')}
				{@render unavailableRead(t('security.devices.failed'), loadDevices, devicesRes.error,
					reading('devices') ? t('security.devices.loading') : '')}
			{:else if phases.devices !== 'ready'}
				<p class="sj-loading" role="status">{t('security.devices.loading')}</p>
			{:else if devices.length === 0}
				<p class="sj-empty">{t('security.devices.empty')}</p>
			{:else}
				<Card flush>
					<ul class="sj-devices">
						{#each devices as d, i (`${d.device_name}-${i}`)}
							{@const name = deviceName(d)}
							<li class="sj-device-row">
								<div class="sj-device-name">
									{#if name.length > 64}
										<details>
											<summary>{t('security.devices.full', { summary: name.slice(0, 40) })}</summary>
											<p>{name}</p>
										</details>
									{:else}
										<strong>{name || t('security.signins.unknownDevice')}</strong>
									{/if}
									{#if d.is_current_device === true}<span>{t('security.devices.current')}</span>{/if}
								</div>
								<dl>
									<div><dt>{t('security.devices.platform')}</dt><dd>{d.platform?.trim() || t('security.devices.unknown')}</dd></div>
									<div><dt>{t('security.devices.seen')}</dt><dd>{fmtTime(d.last_seen)}</dd></div>
									<div><dt>{t('security.devices.trust')}</dt><dd>{t(trustLabel(d.trust_tier))}</dd></div>
								</dl>
							</li>
						{/each}
					</ul>
				</Card>
			{/if}
		{/if}

		<!-- History tab — sign-ins + sessions (D-C surfaces 1+2) -->
		{#if activeTab === 'history'}
			<!-- ── Your sign-ins (D-C surface 1) ── -->
			<section aria-busy={signInsLoading}>
				<h2 class="sj-section-title" tabindex="-1" bind:this={overviewTitle}>{t('security.signins.heading')}</h2>
				<p class="sj-card-desc">{t('security.signins.subtitle')}</p>

				<!-- failed_distinct banner + filter (D-C) -->
				{#if failedDistinct && failedDistinct.count > 0}
					<div data-testid="failed-summary" class="sj-failed-summary">
						<Badge variant="warning" dot label={t('security.signins.failedSummary', { count: String(failedDistinct.count), locations: String(failedDistinct.locations) })} />
					</div>
				{/if}
				{#if failedOnly || (failedDistinct && failedDistinct.count > 0)}
					<label class="sj-failed-toggle">
						<input
							type="checkbox"
							data-testid="failed-only-toggle"
							checked={failedOnly}
							onchange={(e) => { failedOnly = e.currentTarget.checked; void loadSignIns(); }}
						/>
						{t('security.signins.failedOnly')}
					</label>
				{/if}

				{#if signInsLoading}
					<ul data-testid="signins-skeleton" role="status" aria-label={t('security.signins.loading')} class="sj-skeleton-list">
						{#each Array(5) as _, i (i)}<li class="sj-skeleton-row"></li>{/each}
					</ul>
				{:else if signInsError}
					<div data-testid="signins-error" role="alert" class="sj-error-bed">
						<span>{t('security.signins.error')}</span>
						<Button variant="secondary" size="sm" onclick={() => loadSignIns()}>{t('common.retry')}</Button>
					</div>
				{:else if signIns.length === 0 && !failedOnly}
					<div data-testid="signins-empty"><EmptyState title={t('security.signins.empty')} /></div>
				{:else if signIns.length === 0 && failedOnly}
					<EmptyState title={t('security.signins.failedNone')} />
				{:else}
					<ul role="list" class="sj-signins-list">
						{#each signIns as ev, i (`${ev.id}-${i}`)}
							{@const outcome = ev.success ? t('security.signins.outcome.success') : t('security.signins.outcome.failed')}
							{@const rowMethod = readableMethod('authMethod', ev.authMethod) ||
								readableMethod('client', ev.client) || t('security.devices.unknown')}
							<li
								data-testid="signin-row-{ev.id}"
								role="listitem"
								aria-current={ev.current ? 'true' : undefined}
								aria-label={t('security.signins.rowAria', {
									outcome,
									location: ev.location || t('security.signins.unknownGeo'),
									device: ev.device || t('security.signins.unknownDevice'),
									time: fmtTime(ev.occurred_at),
									authMethod: rowMethod,
								})}
								class="sj-signin-row"
								class:sj-signin-row--current={ev.current}
							>
								<div class="sj-signin-primary">
									<span>{ev.device?.trim() || t('security.signins.unknownDevice')}</span>
									<span class="sj-muted">{ev.location || t('security.signins.unknownGeo')}</span>
								</div>
								<span class="sj-caption">{fmtTime(ev.occurred_at)} · {rowMethod}</span>
								<div class="sj-signin-badges">
									{#if ev.current}
										<span data-tone="info"><Badge variant="info" dot label={t('security.signins.current')} /></span>
									{:else if ev.cluster}
										<span data-tone="danger"><Badge variant="danger" dot label={t('security.signins.outcome.failedCluster')} /></span>
									{:else if !ev.success}
										<span data-tone="warning"><Badge variant="warning" dot label={t('security.signins.outcome.failed')} /></span>
									{:else if ev.newGeo}
										<span data-tone="info"><Badge variant="info" dot label={t('security.signins.newGeo')} /></span>
									{/if}
								</div>
								{#if !ev.success || ev.cluster}
									<button class="sj-link-btn" onclick={() => openSecureDialog()}>{t('security.not_me')}</button>
								{/if}
							</li>
						{/each}
					</ul>
					{#if total > signIns.length}
						<div data-testid="signins-showing-of" class="sj-caption">{t('security.signins.showingOf', { shown: String(signIns.length), total: String(total) })}</div>
						<Button data-testid="signins-load-more" variant="ghost" size="sm" onclick={() => loadSignIns(true)}>{t('security.signins.loadMore')}</Button>
					{/if}
				{/if}
			</section>

			<!-- ── Active sessions (D-C surface 2) ── -->
			<section class="sj-sessions-section">
				<h2 class="sj-section-title">{t('security.sessions.heading')}</h2>
				{#if !sessionsKnown}
					{#if retryVisible('sessions')}
						{@render unavailableRead(t('security.sessions.failed'), loadSessions, sessionsRes.error,
							reading('sessions') ? t('security.sessions.loading') : '')}
					{:else}
						<p class="sj-loading" role="status">{t('security.sessions.loading')}</p>
					{/if}
				{:else if sessions.length === 0}
					<p class="sj-card-desc">{t('security.sessions.none')}</p>
				{:else}
					{#if sessions.length === 1 && sessions[0].current}
						<p data-testid="sessions-only-current" class="sj-card-desc">{t('security.sessions.empty')}</p>
					{/if}
					<ul role="list" class="sj-sessions-list">
						{#each sessions as s (s.id)}
							<li role="listitem" class="sj-session-row">
								<div class="sj-signin-primary">
									<span>{s.device?.trim() || t('security.signins.unknownDevice')}</span>
									<span class="sj-muted">{s.location?.trim() || t('security.signins.unknownGeo')}</span>
								</div>
								<span class="sj-caption">{t('security.sessions.lastUsed', { when: fmtTime(s.last_used_at) })}</span>
								{#if s.current}<Badge variant="info" dot label={t('security.sessions.current')} />{/if}
								<Button
									data-testid="session-revoke-{s.id}"
									variant="secondary"
									size="sm"
									disabled={revoking || secureCommitting}
									aria-label={t('security.sessions.signOutAria', {
										device: s.device?.trim() || t('security.signins.unknownDevice'),
										location: s.location?.trim() || t('security.signins.unknownGeo')
									})}
									onclick={() => confirmRevoke(s)}
								>{t('security.sessions.signOut')}</Button>
							</li>
						{/each}
					</ul>
				{/if}
				<div class="sj-sessions-actions">
					<Button data-testid="revoke-all-trigger" variant="ghost" size="sm" disabled={revoking || secureCommitting}
						onclick={() => (showRevokeAll = true)}>{t('security.sessions.revokeAll')}</Button>
					<Button data-testid="secure-account-trigger" variant="danger" size="sm" disabled={revoking || secureCommitting}
						onclick={openSecureDialog}>{t('security.secure_account')}</Button>
				</div>
			</section>
		{/if}

			<!-- TOTP tab -->
			{#if activeTab === 'totp'}
			<Card>
				<h2 class="sj-section-title" tabindex="-1" bind:this={overviewTitle}>{t('security.authenticator.heading')}</h2>
				{#if phases.passkeys === 'failed'}
					{@render unavailableRead(t('settings.passkeys.failed'), loadPasskeys)}
				{:else if reading('passkeys')}
					<p class="sj-loading" role="status">{t('settings.passkeys.loading')}</p>
				{/if}

				{#if phases.account === 'failed'}
					{@render unavailableRead(t('security.authenticator.failed'), loadAccount, meRes.error)}
				{:else if totpEnabled === null}
					<p class="sj-loading" role="status">{t('common.loading')}</p>
				{:else if totpSetup.secret}
					<p class="sj-card-desc">{t('settings.authenticator.manual')}</p>
						<pre class="sj-totp-secret">{totpSetup.secret}</pre>
						<div class="sj-totp-row">
						<Input size="md" label={t('mfa.code')} bind:value={totpConfirmCode} mono inputmode="numeric" maxlength={6} />
						<Button variant="primary" size="sm" onclick={handleConfirmTOTP} disabled={totpLoading || reauthOpen || totpConfirmCode.length < 6}>
							{totpLoading ? t('mfa.verifying') : t('settings.authenticator.verify')}
							</Button>
						</div>
					{:else if totpEnabled}
						<div class="sj-totp-status">
						<Badge variant="success" dot label={t('security.authenticator.active')} />
						<Button variant="secondary" size="sm" onclick={handleSetupTOTP}
							disabled={totpLoading || recoveryBusy || reauthOpen || totpRemoveOpen}>{t('security.authenticator.replace')}</Button>
						<Button variant="secondary" size="sm" onclick={handleRemoveTOTP}
							disabled={totpLoading || reauthOpen || totpRemoveOpen || recoveryBusy}>{t('security.authenticator.remove')}</Button>
						</div>
						{#if totpRemoveOpen}
							<div class="sj-totp-remove-form" data-testid="totp-remove-form">
							<Input size="md" label={t('login.password')} type="password" bind:value={totpRemovePassword} autocomplete="current-password" />
							<Input size="md" label={t('settings.authenticator.code')} bind:value={totpRemoveCode} mono />
							<Input size="md" label={t('settings.authenticator.confirm', { word: 'REMOVE' })} bind:value={totpRemoveConfirm} mono />
							<p class="sj-card-desc">{t('settings.authenticator.support')}</p>
							<div class="sj-totp-row">
								<Button variant="secondary" size="sm" onclick={clearRemoval} disabled={totpLoading}>
									{t('common.cancel')}
									</Button>
									<Button
										variant="danger"
										size="sm"
										data-testid="totp-remove-confirm"
										onclick={handleConfirmRemoveTOTP}
										disabled={totpLoading || !totpRemoveReady}
									>
									{totpLoading ? t('settings.authenticator.removing') : t('settings.authenticator.disable')}
									</Button>
								</div>
							</div>
						{/if}
					{:else}
					<p class="sj-card-desc">{t('security.authenticator.inactive')}</p>
					<Button variant="secondary" size="sm" onclick={handleSetupTOTP}
						disabled={totpLoading || recoveryBusy || reauthOpen || !reauthMethods.length}>
						{totpLoading ? t('mfa.enroll_setting_up') : t('settings.authenticator.setup')}
						</Button>
					{/if}
				{#if totpError}<p class="sj-error" role="alert">{t(totpError)}</p>{/if}

					<!-- v7 §3.1: fresh-proof handoff for the gated first-enrollment /
					     replacement / recovery-regeneration arms, method-aware for
					     C1 (WebAuthn-UV or TOTP) with password only for C2/C3. -->
				{#if reauthOpen && pendingReauth && reauthMethods.length}
						<MfaReauthHandoff
							operation={pendingReauth.operation}
							methods={reauthMethods}
							onproof={handleReauthProof}
							oncancel={cancelReauth}
						/>
					{/if}

					<!-- Recovery codes: regeneration replaces every code, so it
					     rides the re-auth handoff for every account. -->
					<div class="sj-totp-remove-form">
					<h3 class="sj-section-title" tabindex="-1" bind:this={recoveryTitle}>{t('security.recovery.heading')}</h3>
						<p class="sj-card-desc">{t('security.recovery.desc')}</p>
						{#if recoveryCodes.length > 0}
							<pre class="sj-totp-secret" data-testid="recovery-codes">{recoveryCodes.join('\n')}</pre>
							<p class="sj-card-desc">{t('security.recovery.save_hint')}</p>
						{/if}
					{#if recoveryError}<p class="sj-error" role="alert">{t(recoveryError)}</p>{/if}
						<Button
							variant="secondary"
							size="sm"
							data-testid="recovery-regenerate"
							onclick={handleRegenerateRecovery}
							disabled={recoveryBusy || reauthOpen || totpLoading || !!totpSetup.secret || totpRemoveOpen || !reauthMethods.length}
						>
							{recoveryBusy ? t('security.recovery.regenerating') : t('security.recovery.regenerate')}
						</Button>
					</div>
				</Card>
			{/if}
	{/if}

	{#if admitted}
	<!-- Client cert status card (Task E — always visible, independent load) -->
	<CertStatusCard
		status={certStatus}
		loading={certLoading}
		error={certError}
		onRetry={loadCertStatus}
	/>

	<!-- S/MIME Certificates card (always visible, independent load) -->
	<Card title={t('settings.smime.title')}>
		{#if smimeLoading}
			<p class="sj-loading">{t('common.loading')}</p>
		{:else if smimeError}
		{@render unavailableRead(smimeError, () => { if (!reading('smime')) void loadSmimeCerts(); })}
		{:else if smimeCerts.length === 0}
			<p class="sj-card-desc">{t('settings.smime.no_certs')}</p>
			<p class="sj-smime-hint">{t('settings.smime.empty_hint')}</p>
		{:else}
			<!-- Keyboard users need focus here to scroll through the certificate columns. -->
			<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div class="sj-table-region" role="region" tabindex="0" aria-label={t('settings.smime.title')}>
			<table class="sj-table sj-smime-table">
				<thead>
					<tr>
						<th>{t('settings.smime.label')}</th>
						<th>{t('settings.smime.expires')}</th>
						<th aria-label={t('settings.smime.set_default')}></th>
						<th aria-label={t('settings.smime.delete')}></th>
					</tr>
				</thead>
				<tbody>
					{#each smimeCerts as cert (cert.id)}
						<tr>
							<td>
								<span class="sj-smime-label">{cert.label}</span>
								{#if cert.isDefault}
									<Badge variant="success" label={t('settings.smime.default')} />
								{/if}
							</td>
							<td class="sj-muted">
								{Number.isFinite(Date.parse(cert.expiresAt)) ? formatDate(cert.expiresAt) : t('security.devices.unknown')}
								{#if isExpired(cert.expiresAt)}
									<Badge variant="warning" label={t('settings.smime.expired')} />
								{/if}
							</td>
							<td>
								{#if !cert.isDefault}
									<Button variant="secondary" size="sm" onclick={() => handleSetDefault(cert)}>
										{t('settings.smime.set_default')}
									</Button>
								{/if}
							</td>
							<td>
								<Button variant="secondary" size="sm" onclick={() => requestDeleteCert(cert)}>
									{t('settings.smime.delete')}
								</Button>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
			</div>
		{/if}

		<!-- Upload form -->
		<div class="sj-smime-upload">
			<p class="sj-smime-upload-heading">{t('settings.smime.upload')}</p>
			<div class="sj-smime-upload-fields">
				<Input
					size="md"
					label={t('settings.smime.label')}
					bind:value={smimeLabel}
				/>
				<div class="sj-smime-file-group">
					<label class="sj-smime-file-label">
						<span class="sj-smime-file-name">{t('settings.smime.cert_file')}</span>
						<input
							type="file"
							accept=".pem,.crt,.cer"
							class="sj-smime-file-input"
							onchange={(e) => {
								smimeCertFile = (e.currentTarget as HTMLInputElement).files?.[0] ?? null;
							}}
						/>
					</label>
					<label class="sj-smime-file-label">
						<span class="sj-smime-file-name">{t('settings.smime.key_file')}</span>
						<input
							type="file"
							accept=".pem,.key"
							class="sj-smime-file-input"
							onchange={(e) => {
								smimeKeyFile = (e.currentTarget as HTMLInputElement).files?.[0] ?? null;
							}}
						/>
					</label>
				</div>
				<Button
					variant="primary"
					size="sm"
					onclick={handleSmimeUpload}
					disabled={smimeUploading || !smimeLabel.trim() || !smimeCertFile || !smimeKeyFile}
				>
					{smimeUploading ? t('common.loading') : t('settings.smime.upload_btn')}
				</Button>
			</div>
			{#if smimeUploadError}
				<p class="sj-error" role="alert">{smimeUploadError}</p>
			{/if}
		</div>
	</Card>
	{/if}
</div>

<div class="sj-security-dialogs">

<!-- D-I.1 per-session revoke -->
<Dialog
	open={showRevoke}
	title={t('security.sessions.revokeTitle')}
	onClose={() => (showRevoke = false)}
>
	{#if revokeTarget?.current}
		<p data-testid="revoke-current-warning" class="sj-dialog-body">{t('security.sessions.revokeCurrentBody')}</p>
	{:else}
		<p class="sj-dialog-body">{t('security.sessions.revokeBody', {
			device: revokeTarget?.device?.trim() || t('security.signins.unknownDevice'),
			location: revokeTarget?.location?.trim() || t('security.signins.unknownGeo')
		})}</p>
	{/if}
	{#snippet footer()}
		<Button variant="secondary" size="sm" onclick={() => (showRevoke = false)}>{t('common.cancel')}</Button>
		<Button variant="danger" size="sm" disabled={!admitted || revoking} onclick={() => revokeTarget && revoke(revokeTarget)}>
			{t('security.sessions.revokeConfirm')}
		</Button>
	{/snippet}
</Dialog>

<!-- D-I.2 sign-out everywhere -->
<Dialog
	open={showRevokeAll}
	title={t('security.sessions.revokeAllTitle')}
	onClose={() => (showRevokeAll = false)}
>
	<p class="sj-dialog-body">{sessionsKnown
		? t('security.sessions.revokeAllBody', { count: String(sessions.length) })
		: t('security.sessions.revokeAllUnknown')}</p>
	{#snippet footer()}
		<Button variant="secondary" size="sm" onclick={() => (showRevokeAll = false)}>{t('common.cancel')}</Button>
		<Button data-testid="revoke-all-confirm" variant="danger" size="sm" disabled={!admitted || revoking}
			onclick={() => revoke(null)}>{t('security.sessions.revokeAllConfirm')}</Button>
	{/snippet}
</Dialog>

<!-- D-I.3 secure account (Tier-3) -->
<Dialog
	open={showSecure}
	title={t('security.secure_account.title')}
	onClose={closeSecureDialog}
>
	<p class="sj-dialog-body">{t('security.secure_account.body_self')}</p>
	<ul class="sj-effect-list" id="{confirmationId}-effects">
		<li>{t('security.effect.revoke_all')}</li>
		<li>{t('security.effect.force_reset')}</li>
	</ul>
	{#if secureListLoading}
		<ul role="status" aria-label={t('security.sessions.loading')} class="sj-skeleton-list"><li class="sj-skeleton-row"></li></ul>
	{:else if secureListError}
		<div data-testid="secure-list-error" role="alert" class="sj-error-bed">
			{t('security.secure_account.listError')}
			<Button variant="secondary" size="sm" onclick={loadPreview}>{t('common.retry')}</Button>
		</div>
	{:else}
		{#if revocableSessions.length > 0}
			<ul role="list" class="sj-sessions-mini">
				{#each revocableSessions as s (s.id)}
				<li>{s.device?.trim() || t('security.signins.unknownDevice')} · {t('security.sessions.lastUsed', { when: fmtTime(s.last_used_at) })}</li>
				{/each}
			</ul>
		{:else}
			<p class="sj-dialog-body">{t('security.secure_account.no_others')}</p>
		{/if}
	{/if}
	<label class="sj-field__label" id="{confirmationId}-prompt" for="{confirmationId}-input">
		{t('security.secure_account.typePrompt', { value: 'SECURE' })}
	</label>
	<Input id="{confirmationId}-input" data-testid="secure-account-type" bind:value={secureToken}
		mono disabled={secureCommitting} autocomplete="off"
		aria-describedby="{confirmationId}-effects {confirmationId}-prompt"
		error={secureError ? t('security.secure_account.error') : undefined} />
	{#snippet footer()}
		<Button variant="secondary" size="sm" onclick={closeSecureDialog} disabled={secureCommitting}>{t('common.cancel')}</Button>
		<Button
			data-testid="secure-account-confirm"
			variant="danger"
			size="sm"
			disabled={!canSecure}
			aria-disabled={!canSecure || undefined}
			onclick={secureAccount}
		>{secureCommitting ? t('security.secure_account.committing') : t('security.secure_account.confirm')}</Button>
	{/snippet}
</Dialog>
</div>

{#if admitted}
<!-- Contacts' Certificates card (SP1 Phase 6) -->
<Card title={t('settings.contacts_certs.title')}>
	{#if contactCertsLoading}
		<p class="sj-loading">{t('common.loading')}</p>
	{:else if contactCertsError}
	{@render unavailableRead(contactCertsError, () => { if (!reading('contacts')) void loadContactCerts(); })}
	{:else if contactCerts.length === 0}
		<p class="sj-contacts-cert-empty-title">{t('settings.contacts_certs.empty_title')}</p>
		<p class="sj-card-desc">{t('settings.contacts_certs.empty_body')}</p>
	{:else}
		<!-- Keyboard users need focus here to scroll through the certificate columns. -->
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
			<div class="sj-table-region" role="region" tabindex="0" aria-label={t('settings.contacts_certs.title')}>
		<table class="sj-table sj-contacts-cert-table">
			<thead>
				<tr>
					<th>{t('settings.contacts_certs.address')}</th>
					<th>{t('settings.contacts_certs.source')}</th>
					<th>{t('settings.contacts_certs.expires')}</th>
					<th aria-label={t('settings.contacts_certs.delete')}></th>
				</tr>
			</thead>
			<tbody>
				{#each contactCerts as cert (cert.id)}
					<tr>
						<td>
							<span class="sj-contacts-cert-email">{cert.email}</span>
							{#if cert.label}
								<span class="sj-contacts-cert-label">{cert.label}</span>
							{/if}
						</td>
						<td>
							<Badge
								variant="neutral"
								label={cert.source === 'harvested'
									? t('settings.contacts_certs.source_harvested')
									: t('settings.contacts_certs.source_imported')}
							/>
							{#if !cert.isEncryptCapable && cert.source === 'harvested'}
								<Badge variant="neutral" label={t('settings.contacts_certs.signing_only')} />
							{/if}
						</td>
						<td class="sj-muted">
							{Number.isFinite(Date.parse(cert.notAfter)) ? formatDate(cert.notAfter) : t('security.devices.unknown')}
							{#if isExpiredContact(cert)}
								<Badge variant="warning" label={t('settings.contacts_certs.expired')} />
							{:else if isExpiringSoonContact(cert)}
								<Badge variant="warning" label={t('settings.contacts_certs.expiring_soon')} />
							{/if}
						</td>
						<td>
							<Button variant="secondary" size="sm" onclick={() => (pendingDeleteContact = cert)}>
								{t('settings.contacts_certs.delete')}
							</Button>
						</td>
					</tr>
				{/each}
			</tbody>
		</table>
		</div>
	{/if}

	<!-- Import form -->
	<div class="sj-smime-upload">
		<p class="sj-smime-upload-heading">{t('settings.contacts_certs.import_heading')}</p>
		<div class="sj-smime-upload-fields">
			<Input
				size="md"
				label={t('settings.contacts_certs.label')}
				bind:value={contactCertLabel}
			/>
			<div class="sj-smime-file-group">
				<label class="sj-smime-file-label">
					<span class="sj-smime-file-name">{t('settings.contacts_certs.cert_file')}</span>
					<input
						type="file"
						accept=".pem,.crt,.cer"
						class="sj-smime-file-input"
						onchange={(e) => {
							contactCertFile = (e.currentTarget as HTMLInputElement).files?.[0] ?? null;
						}}
					/>
				</label>
			</div>
			<Button
				variant="primary"
				size="sm"
				onclick={handleImportContactCert}
				disabled={contactCertImporting || !contactCertFile}
			>
				{contactCertImporting ? t('settings.contacts_certs.importing') : t('settings.contacts_certs.import_btn')}
			</Button>
		</div>
		{#if contactCertImportError}
			<p class="sj-error" role="alert">{contactCertImportError}</p>
		{/if}
	</div>
</Card>

<!-- Legacy dialogs -->
<Dialog
	open={pendingDelete !== null}
	title={t('settings.smime.delete') + ' — ' + (pendingDelete?.label ?? '')}
	onClose={() => (pendingDelete = null)}
>
	<p class="sj-dialog-body">{t('settings.smime.delete_confirm')}</p>
	{#snippet footer()}
		<Button variant="secondary" size="sm" onclick={() => (pendingDelete = null)}>{t('common.cancel')}</Button>
		<Button variant="danger" size="sm" onclick={confirmDeleteCert}>{t('settings.smime.delete')}</Button>
	{/snippet}
</Dialog>

<Dialog
	open={pendingDeleteContact !== null}
	title={t('settings.contacts_certs.delete') + (pendingDeleteContact?.email ? ' — ' + pendingDeleteContact.email : '')}
	onClose={() => (pendingDeleteContact = null)}
>
	<p class="sj-dialog-body">{t('settings.contacts_certs.delete_confirm')}</p>
	{#snippet footer()}
		<Button variant="secondary" size="sm" onclick={() => (pendingDeleteContact = null)}>{t('common.cancel')}</Button>
		<Button variant="danger" size="sm" onclick={confirmDeleteContactCert}>{t('settings.contacts_certs.delete')}</Button>
	{/snippet}
</Dialog>
{/if}

<Toast />

<style>
	.visually-hidden {
		position: absolute;
		width: 1px;
		height: 1px;
		padding: 0;
		margin: -1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
		border: 0;
	}

	.sj-security-page {
		max-width: 800px;
		min-width: 0;
		overflow-wrap: anywhere;
		margin: 0 auto;
		padding: clamp(16px, 4vw, 28px) clamp(12px, 4vw, 24px) 48px;
		display: flex;
		flex-direction: column;
		gap: 16px;
	}

	.sj-page-title {
		font-size: clamp(20px, 16px + 1.2vw, 24px);
		font-weight: 600;
		letter-spacing: var(--tracking-display);
		margin: 0;
		color: var(--text-primary);
	}

	.sj-section-title {
		font-size: var(--text-md);
		font-weight: var(--weight-semibold);
		margin: 0 0 4px;
		color: var(--text-primary);
	}

	.sj-score-layout {
		display: flex;
		flex-direction: column;
		gap: 12px;
	}

	.sj-score-value {
		display: grid;
		grid-template-columns: auto minmax(0, 1fr);
		align-items: center;
		gap: var(--space-4);
		color: var(--text-primary);
		font-variant-numeric: tabular-nums;
	}

	.sj-score-checks,
	.sj-devices {
		display: grid;
		grid-template-columns: minmax(0, 1fr);
		margin: 0;
		padding: 0;
		list-style: none;
	}

	.sj-check-row {
		display: flex;
		overflow-wrap: anywhere;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1) var(--space-3);
		padding: var(--space-2) 0;
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	.sj-check-name {
		flex: 1 1 12rem;
		font-weight: var(--weight-medium);
	}

	.sj-device-row {
		display: grid;
		grid-template-columns: minmax(0, 2fr) minmax(0, 5fr);
		gap: var(--space-3);
		padding: var(--space-4);
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	.sj-check-row + .sj-check-row,
	.sj-device-row + .sj-device-row {
		border-top: 1px solid var(--border-default);
	}

	.sj-device-row dl {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, 2fr) minmax(0, 1fr);
		gap: var(--space-2);
		margin: 0;
	}

	.sj-device-row dt,
	.sj-device-name > span {
		display: block;
		color: var(--text-secondary);
	}

	.sj-device-row dd,
	.sj-device-name p {
		margin: var(--space-1) 0 0;
	}

	.sj-device-name summary {
		cursor: pointer;
		color: var(--link);
		text-decoration: underline;
		text-underline-offset: 0.18em;
		min-height: var(--touch-target-min);
	}

	.sj-security-page :global(.tabs) {
		display: grid;
		grid-template-columns: repeat(3, minmax(0, 1fr));
	}

	.sj-security-page :global(.tab) {
		min-width: 0;
		min-height: var(--touch-target-min);
		height: auto;
		justify-content: center;
		padding: var(--space-2) var(--space-1);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	.sj-security-page :global(.card),
	.sj-security-page :global(.sj-field),
	.sj-security-page :global(.sj-input),
	.sj-security-dialogs :global(.sj-field) {
		min-width: 0;
	}

	.sj-failed-summary :global(.badge) {
		white-space: normal;
	}

	.sj-security-dialogs :global(.sj-dialog__footer) {
		flex-wrap: wrap;
	}

	.sj-section-title:focus,
	.sj-device-name summary:focus-visible,
	.sj-link-btn:focus-visible,
	.sj-table-region:focus-visible {
		outline: 2px solid var(--accent);
		outline-offset: 2px;
	}

	@media (forced-colors: active) {
		.sj-section-title:focus,
		.sj-device-name summary:focus-visible,
		.sj-link-btn:focus-visible,
		.sj-table-region:focus-visible {
			outline-color: Highlight;
		}
	}

	@media (max-width: 767px), (pointer: coarse) {
		.sj-security-page :global(.sj-btn),
		.sj-security-dialogs :global(.sj-btn),
		.sj-security-dialogs :global(.sj-input) {
			height: auto;
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
			max-width: 100%;
			white-space: normal;
			overflow-wrap: anywhere;
		}
	}


	.sj-table-region {
		max-width: 100%;
		overflow-x: auto;
	}
	.sj-table {
		width: 100%;
		border-collapse: collapse;
	}

	.sj-table th, .sj-table td {
		padding: 8px 12px;
		text-align: left;
		border-bottom: 1px solid var(--border-default);
	}

	.sj-table th {
		font-size: var(--text-xs);
		font-weight: 500;
		color: var(--text-secondary);
		text-transform: uppercase;
		letter-spacing: 0.04em;
	}

	.sj-table td {
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	.sj-muted { color: var(--text-secondary); }

	.sj-empty {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	.sj-card-desc {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0 0 8px;
		line-height: 1.5;
	}

	.sj-caption {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}

	.sj-totp-secret {
		font-family: var(--font-mono);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		background: var(--surface-sunken);
		padding: 8px 12px;
		border-radius: var(--radius-sm);
		margin: 8px 0;
		overflow-x: auto;
		user-select: all;
	}

	.sj-totp-row {
		display: flex;
		flex-wrap: wrap;
		align-items: flex-end;
		gap: 10px;
		margin-top: 8px;
	}

	.sj-totp-remove-form {
		display: flex;
		flex-direction: column;
		gap: 8px;
		margin-top: 12px;
		padding-top: 12px;
		border-top: 1px solid var(--border-default);
	}

	.sj-totp-remove-form .sj-totp-row {
		align-items: center;
		margin-top: 0;
	}

	.sj-totp-status {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 10px;
	}

	.sj-loading { color: var(--text-secondary); }
	.sj-error { color: var(--danger-fg); font-size: var(--text-sm); }

	.sj-dialog-body {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0;
		line-height: 1.5;
	}

	/* S/MIME card */
	.sj-smime-hint {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0 0 12px;
		line-height: 1.5;
	}

	.sj-smime-table {
		margin-bottom: 16px;
	}

	.sj-smime-label {
		font-weight: 500;
		margin-right: 6px;
	}

	.sj-smime-upload {
		border-top: 1px solid var(--border-default);
		padding-top: 16px;
		margin-top: 8px;
		display: flex;
		flex-direction: column;
		gap: 10px;
	}

	.sj-smime-upload-heading {
		font-size: var(--text-sm);
		font-weight: 600;
		color: var(--text-primary);
		margin: 0;
	}

	.sj-smime-upload-fields {
		display: flex;
		flex-direction: column;
		gap: 10px;
	}

	.sj-smime-file-group {
		display: flex;
		flex-direction: column;
		gap: 8px;
	}

	.sj-smime-file-label {
		display: flex;
		flex-direction: column;
		gap: 4px;
	}

	.sj-smime-file-name {
		font-size: var(--text-xs);
		font-weight: 500;
		color: var(--text-secondary);
		text-transform: uppercase;
		letter-spacing: 0.04em;
	}

	.sj-smime-file-input {
		max-width: 100%;
		min-width: 0;
		font-size: var(--text-sm);
		color: var(--text-primary);
	}

	/* Task 12 — Sign-ins */
	.sj-signins-list, .sj-sessions-list {
		list-style: none;
		padding: 0;
		margin: 0;
		display: flex;
		flex-direction: column;
		gap: 0;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		overflow: hidden;
	}

	.sj-signin-row, .sj-session-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 10px;
		padding: 12px 16px;
		border-bottom: 1px solid var(--border-subtle);
		font-size: var(--text-sm);
		min-height: var(--touch-target-min);
	}

	.sj-signin-row:last-child, .sj-session-row:last-child {
		border-bottom: none;
	}

	.sj-signin-row--current {
		background: var(--surface-selected);
	}

	.sj-signin-primary {
		flex: 1;
		min-width: 0;
		display: flex;
		flex-direction: column;
		gap: 2px;
		color: var(--text-primary);
		font-weight: 500;
	}

	.sj-signin-badges {
		display: flex;
		align-items: center;
		gap: 4px;
	}

	.sj-sessions-actions {
		display: flex;
		flex-wrap: wrap;
		gap: 8px;
		margin-top: 8px;
	}

	.sj-failed-summary {
		margin-bottom: 8px;
	}

	.sj-failed-toggle {
		display: inline-flex;
		align-items: center;
		gap: 6px;
		font-size: var(--text-sm);
		color: var(--text-primary);
		cursor: pointer;
		margin-bottom: 12px;
		min-height: var(--touch-target-min);
	}

	.sj-skeleton-list {
		list-style: none;
		padding: 0;
		margin: 0;
		display: flex;
		flex-direction: column;
		gap: 8px;
	}

	.sj-skeleton-row {
		height: 44px;
		background: var(--surface-sunken);
		border-radius: var(--radius-sm);
		animation: sj-shimmer 1.4s ease-in-out infinite;
	}

	@media (prefers-reduced-motion: reduce) {
		.sj-skeleton-row { animation: none; }
	}

	@keyframes sj-shimmer {
		0%, 100% { opacity: 1; }
		50% { opacity: 0.5; }
	}

	.sj-error-bed {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 10px;
		padding: 12px 16px;
		border-radius: var(--radius-sm);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-sm);
	}

	.sj-retrying {
		background: var(--surface-sunken);
		color: var(--text-primary);
	}

	.sj-effect-list {
		padding-left: 20px;
		margin: 8px 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
		line-height: 1.6;
	}

	.sj-sessions-mini {
		list-style: none;
		padding: 8px 0;
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}

	.sj-link-btn {
		background: none;
		border: none;
		padding: 0;
		color: var(--link);
		font-size: var(--text-xs);
		cursor: pointer;
		text-decoration: underline;
		min-height: var(--touch-target-min);
	}

	.sj-field__label {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		display: block;
		margin-top: 12px;
		margin-bottom: 4px;
	}

	.sj-sessions-section {
		display: flex;
		flex-direction: column;
		gap: 8px;
	}

	@media (max-width: 760px) {
		.sj-signin-row, .sj-session-row {
			flex-direction: column;
			align-items: flex-start;
		}

		.sj-device-row,
		.sj-device-row dl {
			grid-template-columns: minmax(0, 1fr);
		}

		.sj-device-row dl > div {
			display: grid;
			grid-template-columns: minmax(0, 2fr) minmax(0, 3fr);
			gap: var(--space-2);
		}

		.sj-device-row dd { margin: 0; }
	}

	/* Contacts' Certificates card */
	.sj-contacts-cert-empty-title {
		font-size: var(--text-sm);
		font-weight: 600;
		color: var(--text-primary);
		margin: 0 0 4px;
	}

	.sj-contacts-cert-table {
		margin-bottom: 16px;
	}

	.sj-contacts-cert-email {
		font-weight: 500;
		margin-right: 6px;
	}

	.sj-contacts-cert-label {
		font-size: var(--text-xs);
		color: var(--text-secondary);
	}
</style>
