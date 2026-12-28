<svelte:options runes={true} />

<script lang="ts">
	import { onMount, onDestroy, tick, untrack } from 'svelte';
	import { get } from 'svelte/store';
	import { captureMailLogin } from '$lib/offline/personalSession';

	import { loadSession, uploadBlob } from '$lib/jmap/client';
	import { composeStore } from '$lib/stores/compose';
	import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';
	import { createJmapRefreshAdapter, PIM_DEBOUNCE_MS } from '$lib/sync/webmail/adapters/jmapOnline';
	import { parseError } from '$lib/errors';
	import { httpRequest } from '$lib/http';
	import { validate, required, maxLength, isEmail, normalize } from '$lib/validation';
	import {
		Dialog, Button, IconButton, Input, Select, Textarea,
		Avatar, Spinner, ListSkeleton, EmptyState, showToast
	} from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import PimShell from '$lib/components/PimShell.svelte';
	import {
		addressBooks, contacts, selectedAddressBookId, galResults,
		viewMode, searchText, isGAL, duplicates, duplicateContacts,
		loadAddressBooks, loadContacts, searchGAL,
		createContact, updateContact, deleteContact,
		findDuplicates, merge
	} from '$lib/stores/contacts';
	import type { ContactCard } from '$lib/types/jmap';
	import { directoryTree, setDirectoryAccountId } from '$lib/stores/directory';
	import type { DirectoryNode } from '$lib/stores/directory';
	import DirectorySidebar, { validDepartments } from '$lib/components/DirectorySidebar.svelte';
	import DirectoryMemberList from '$lib/components/DirectoryMemberList.svelte';
	import ContactGroupModal from '$lib/components/ContactGroupModal.svelte';
	import CsvImportModal from '$lib/components/CsvImportModal.svelte';
	import { contactGroups, loadGroups, deleteGroup, expandGroup } from '$lib/stores/contactGroups';
	import type { ContactGroup } from '$lib/types/jmap';
	import { normalizeAddresses, addressKindKey, personalContactChannels } from '$lib/utils/directoryAddresses';
	import { t } from '$lib/i18n';

	const startInDirectory = localStorage.getItem('directoryMode') !== 'false';
	let directoryMode = $state(startInDirectory);
	let dirNodes = $state<DirectoryNode[]>([]);
	let dirError = $state(false);
	let dirLoading = $state(true);
	let treeRequest = 0;
	let selectedDeptId = $state<string | null>(null);
	const selectedDepartment = $derived(dirNodes.find((node) => node.id === selectedDeptId));
	let navigating = $state(startInDirectory);
	let navigation = $state<HTMLElement>();
	let content = $state<HTMLElement>();
	let groupRequest = 0;
	let groupLoading = $state(false);
	let groupsFailed = $state(false);
	let groupFailed = $state(false);
	let duplicateRequest = 0;
	let duplicateLoading = $state(false);
	let duplicateFailed = $state(false);
	let dirSearch = $state('');

	// Client-side filter of the directory tree by department name. Matched
	// nodes plus their ancestors are kept so the tree hierarchy is preserved.
	let filteredDirNodes = $derived.by(() => {
		const q = dirSearch.trim().toLowerCase();
		if (!q) return dirNodes;
		const byId = new Map(dirNodes.map((n) => [n.id, n]));
		const keep = new Set<string>();
		for (const n of dirNodes) {
			if (n.name.toLowerCase().includes(q)) {
				keep.add(n.id);
				let pid = n.parentId;
				while (pid && byId.has(pid) && !keep.has(pid)) {
					keep.add(pid);
					pid = byId.get(pid)!.parentId;
				}
			}
		}
		return dirNodes.filter((n) => keep.has(n.id));
	});

	let loading = $state(false);
	let abortController: AbortController | null = null;
	let error = $state('');
	let contactError = $state('');
	let saving = $state(false);
	let acting = $state(false);
	let importing = $state(false);
	let pendingPhoto = $state.raw<ReturnType<typeof uploadBlob> | null>(null);
	const uploading = $derived(pendingPhoto !== null);
	let photoPreview = $state('');
	let forwarding = $state(false);
	let showModal = $state(false);
	let modalMode = $state<'create' | 'edit' | 'detail'>('create');
	let editingContact = $state.raw<ContactCard | null>(null);
	let editorBook = $state<string | null>(null);
	const editorId = $props.id();
	let editor = $state<HTMLFormElement>();
	let savedDraft = '';
	let validated = $state(false);
	let discardOpen = $state(false);
	const formErrors: Record<string, string> = $derived(validated ? validateFields() : {});

	// -- Personal contact groups (A4) --
	let showGroupModal = $state(false);
	let editingGroup = $state<ContactGroup | null>(null);
	let selectedGroupId = $state<string | null>(null);
	let groupMembers = $state<ContactCard[]>([]);
	// -- CSV import (A4) --
	let showCsvModal = $state(false);
	// -- Find & merge duplicates --
	let showDuplicates = $state(false);
	type Cluster = { email: string; contactIds: string[] };
	type Review =
		| { kind: 'contact'; contact: ContactCard; book: string | null }
		| { kind: 'group'; group: ContactGroup }
		| { kind: 'merge'; cluster: Cluster; keep: ContactCard; drop: ContactCard; book: string | null };
	let review = $state.raw<Review | null>(null);
	let reviewError = $state('');
	let recovery = $state.raw<{ kind: Review['kind']; confirmed: boolean; readFailed?: boolean } | null>(null);
	let recovering = $state(false);
	const contactRecovery = $derived(recovery?.kind === 'contact' && !review && showModal);
	const personal = $derived(!directoryMode && !$isGAL && !selectedGroupId);
	const busy = $derived(acting || saving || importing || forwarding || recovering);
	// Per-cluster keep choice (keyed by shared email); default = most-complete.
	let keepChoice = $state<Record<string, string>>({});

	let form = $state({
		addressbookId: '',
		displayName: '',
		firstName: '',
		lastName: '',
		company: '',
		jobTitle: '',
		department: '',
		emails: [{ type: 'home', address: '' }],
		phones: [{ type: 'home', number: '' }],
		notes: '',
		avatar: ''
	});

	let alive = true;
	const loginCurrent = captureMailLogin();
	function active() {
		return alive && loginCurrent();
	}
	let initialContactsLoaded = false;
	let initEffectRan = false;
	let dirtyDuringInit = false;
	let refreshError = $state('');
	let offContactsSync: (() => void) | null = null;

	onMount(async () => {
		try {
			await loadSession();
			if (!active()) return;
			await loadAddressBooks({ isActive: active });
			if (!active()) return;
			await loadDirectory();
			if (!active()) return;
			await refreshGroups();
			if (!active()) return;
			if ($selectedAddressBookId) {
				dirtyDuringInit = false;
				await refreshContacts();
				if (!active()) return;
			}
			// Cross-tab/device reactivity via SyncCoordinator (#555): re-fetch on
			// Contact SyncWakeup, legacy StateChange, and reconnect catch-up.
			offContactsSync = getWebmailSyncCoordinator('member').register(
				createJmapRefreshAdapter({
					consumerId: 'pim:contacts',
					mailboxScopeId: 'primary',
					dataTypes: ['Contact'],
					debounceMs: PIM_DEBOUNCE_MS,
					refresh: () => {
						if (!active()) return;
						return refreshContacts();
					},
				}),
			);
		} catch (e) {
			if (active()) {
				error = parseError(e).message;
				dirLoading = false;
				dirError = true;
			}
		} finally {
			if (active()) {
				initialContactsLoaded = true;
				if (dirtyDuringInit) {
					dirtyDuringInit = false;
					void refreshContacts();
				}
			}
		}
	});

	onDestroy(() => {
		alive = false;
		resetPhotoUpload();
		abortController?.abort();
		abortController = null;
		if (searchTimeout) {
			clearTimeout(searchTimeout);
			searchTimeout = null;
		}
		offContactsSync?.();
		offContactsSync = null;
	});

	function openCreateGroup() {
		editingGroup = null;
		showGroupModal = true;
	}

	function openEditGroup(g: ContactGroup) {
		editingGroup = g;
		showGroupModal = true;
	}

	async function refreshGroups() {
		groupsFailed = false;
		try {
			await loadGroups();
		} catch {
			if (active()) groupsFailed = true;
		}
	}

	async function showList() {
		navigating = false;
		await tick();
		if (active()) content?.focus();
	}

	async function browse() {
		navigating = true;
		await tick();
		if (active()) navigation?.focus();
	}

	async function selectGroup(g: ContactGroup) {
		const ticket = ++groupRequest;
		selectedGroupId = g.id;
		groupMembers = [];
		groupLoading = true;
		groupFailed = false;
		showDuplicates = false;
		isGAL.set(false);
		void showList();
		try {
			const recipients = await expandGroup(g.id);
			if (!active() || ticket !== groupRequest) return;
			groupMembers = recipients.map((recipient, index) => ({
				id: 'grp-' + g.id + '-' + index,
				displayName: recipient.name || recipient.email,
				email: recipient.email,
				emails: [{ type: 'work', address: recipient.email }]
			}));
		} catch {
			if (active() && ticket === groupRequest) groupFailed = true;
		} finally {
			if (active() && ticket === groupRequest) groupLoading = false;
		}
	}

	function clearGroupSelection() {
		groupRequest++;
		selectedGroupId = null;
		groupMembers = [];
		groupLoading = false;
		groupFailed = false;
	}

	// The list rendered in the main pane: a selected group's expanded members win,
	// otherwise GAL results or the address-book contacts.
	const displayedContacts = $derived(
		selectedGroupId ? groupMembers.filter((m) =>
			(m.displayName + ' ' + m.email).toLowerCase().includes($searchText.trim().toLowerCase())
		) : $isGAL ? $galResults : $contacts
	);

	function onCsvDone() {
		showCsvModal = false;
		refreshContacts();
	}

	async function refreshContacts(personalOnly = false) {
		if (!active()) return;
		if (searchTimeout) {
			clearTimeout(searchTimeout);
			searchTimeout = null;
		}
		abortController?.abort();
		const controller = new AbortController();
		abortController = controller;
		const signal = controller.signal;
		refreshError = '';
		loading = true;
		try {
			if ($isGAL && !personalOnly) {
				await searchGAL($searchText, signal);
			} else {
				await loadContacts($selectedAddressBookId, $searchText, signal);
			}
			if (active() && abortController === controller) refreshError = '';
		} catch (e) {
			if (active() && abortController === controller && !signal.aborted && !dirtyDuringInit) {
				refreshError = parseError(e).message;
			}
		} finally {
			if (active() && abortController === controller) {
				loading = false;
			}
		}
	}

	let searchTimeout: ReturnType<typeof setTimeout> | null = null;
	let lastTrackedQuery = '';

	$effect(() => {
		void $selectedAddressBookId;
		const query = $searchText;
		void $isGAL;
		// Stop a previous page chain immediately, including during the debounce.
		abortController?.abort();
		if (searchTimeout) {
			clearTimeout(searchTimeout);
			searchTimeout = null;
		}
		if (!initialContactsLoaded) {
			if (initEffectRan) dirtyDuringInit = true;
			initEffectRan = true;
			lastTrackedQuery = query;
			return;
		}
		const queryChanged = query !== lastTrackedQuery;
		lastTrackedQuery = query;
		if (!queryChanged) {
			if (active()) untrack(() => void refreshContacts());
			return;
		}
		searchTimeout = setTimeout(() => {
			searchTimeout = null;
			if (!active()) return;
			void refreshContacts();
		}, 300);
		return () => {
			if (searchTimeout) {
				clearTimeout(searchTimeout);
				searchTimeout = null;
			}
		};
	});
	$effect(() => {
		const selected = $selectedAddressBookId;
		if (!showModal || modalMode !== 'create' || editorBook !== null) return;
		if (!active() || !personal || !selected || !$addressBooks.some((book) => book.id === selected)) return;
		// The create modal may open before the initial book selection resolves.
		editorBook = selected;
	});

	function selectAddressBook(ab: { id: string; name: string }) {
		clearGroupSelection();
		showDuplicates = false;
		selectedAddressBookId.set(ab.id);
		isGAL.set(false);
		void showList();
	}

	function toggleGAL() {
		clearGroupSelection();
		showDuplicates = false;
		isGAL.set(true);
		void showList();
	}

	function openCreateModal() {
		if (!personal || !active()) return;
		contactError = '';
		editorBook = $selectedAddressBookId;
		modalMode = 'create';
		editingContact = null;
		form = {
			addressbookId: $selectedAddressBookId || '',
			displayName: '',
			firstName: '',
			lastName: '',
			company: '',
			jobTitle: '',
			department: '',
			emails: [{ type: 'home', address: '' }],
			phones: [{ type: 'home', number: '' }],
			notes: '',
			avatar: ''
		};
		savedDraft = JSON.stringify(form);
		validated = false;
		showModal = true;
	}

	function openEditModal(contact: ContactCard) {
		if (!personal || !active() || !$contacts.includes(contact)) return;
		contactError = '';
		editorBook = $selectedAddressBookId;
		modalMode = 'edit';
		editingContact = contact;
		form = {
			addressbookId: contact.addressbookId || $selectedAddressBookId || '',
			displayName: contact.displayName || '',
			firstName: contact.firstName || '',
			lastName: contact.lastName || '',
			company: contact.company || '',
			jobTitle: contact.jobTitle || '',
			department: contact.department || '',
			emails: contact.emails?.length ? contact.emails.map((email) => ({ ...email })) : [{ type: 'home', address: '' }],
			phones: contact.phones?.length ? contact.phones.map((phone) => ({ ...phone })) : [{ type: 'home', number: '' }],
			notes: contact.notes || '',
			avatar: avatarId(contact)
		};
		savedDraft = JSON.stringify(form);
		validated = false;
		showModal = true;
	}

	function openDetailModal(contact: ContactCard) {
		editorBook = $selectedAddressBookId;
		contactError = '';
		modalMode = 'detail';
		editingContact = contact;
		showModal = true;
	}

	function closeModal() {
		if (busy || review || discardOpen) return;
		if (modalMode !== 'detail' && (uploading || photoPreview || savedDraft !== JSON.stringify(form))) {
			discardOpen = true;
			return;
		}
		dismissContact();
	}

	function dismissContact() {
		contactError = '';
		validated = false;
		discardOpen = false;
		resetPhotoUpload();
		showModal = false;
		editingContact = null;
	}

	function addEmail() {
		form.emails = [...form.emails, { type: 'home', address: '' }];
	}
	function removeEmail(i: number) {
		form.emails = form.emails.filter((_, idx) => idx !== i);
	}
	function addPhone() {
		form.phones = [...form.phones, { type: 'home', number: '' }];
	}
	function removePhone(i: number) {
		form.phones = form.phones.filter((_, idx) => idx !== i);
	}

	function contactType(type: string) {
		return ['home', 'work', 'mobile', 'other'].includes(type) ? t('contacts.editor.' + type) : type;
	}

	function typeOptions(phone: boolean) {
		return (phone ? ['home', 'work', 'mobile', 'other'] : ['home', 'work', 'other'])
			.map((value) => ({ value, label: contactType(value) }));
	}

	function validateFields(): Record<string, string> {
		const limit = (n: number) => maxLength(n, t('contacts.editor.maximum', { n: String(n) }));
		const result = validate({
			displayName: [required(t('contacts.editor.nameRequired')), limit(255)],
			firstName: [limit(128)],
			lastName: [limit(128)],
			company: [limit(128)],
			jobTitle: [limit(128)],
			department: [limit(128)],
			notes: [limit(5000)]
		}, {
			displayName: normalize(form.displayName),
			firstName: normalize(form.firstName),
			lastName: normalize(form.lastName),
			company: normalize(form.company),
			jobTitle: normalize(form.jobTitle),
			department: normalize(form.department),
			notes: normalize(form.notes)
		});
		const errors: Record<string, string> = result.valid ? {} : result.errors;
		form.emails.forEach((row, i) => {
			const address = normalize(row.address);
			if (address && isEmail()(address)) errors['email' + i] = t('contacts.editor.emailError');
		});
		form.phones.forEach((row, i) => {
			const message = limit(32)(normalize(row.number));
			if (message) errors['phone' + i] = message;
		});
		return errors;
	}

	async function saveContact() {
		if (!active() || !personal || busy || uploading || discardOpen || review || recovery) return;
		contactError = '';
		if (editorBook !== $selectedAddressBookId ||
			(editingContact && !$contacts.includes(editingContact))) {
			contactError = t('contacts.review.changed');
			return;
		}
		validated = true;
		if (Object.keys(formErrors).length) {
			await tick();
			editor?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
			return;
		}
		saving = true;
		try {
			const data: Partial<ContactCard> = {
				addressbookId: form.addressbookId || undefined,
				displayName: form.displayName,
				firstName: form.firstName,
				lastName: form.lastName,
				company: form.company,
				jobTitle: form.jobTitle,
				department: form.department,
				emails: form.emails.map((row) => ({ ...row, address: normalize(row.address) })).filter((row) => row.address),
				phones: form.phones.map((row) => ({ ...row, number: normalize(row.number) })).filter((row) => row.number),
				notes: form.notes
			};
			if (editingContact ? form.avatar !== avatarId(editingContact) : form.avatar) {
				data.avatar = form.avatar;
			}
			if (modalMode === 'create') {
				await createContact(data);
			} else {
				await updateContact(editingContact!.id, data);
			}
			if (!active() || editorBook !== $selectedAddressBookId) return;
			dismissContact();
			await refreshContacts();
		} catch (e) {
			if (active()) contactError = parseError(e).message;
		} finally {
			saving = false;
		}
	}

	function resetPhotoUpload() {
		pendingPhoto = null;
		if (photoPreview) URL.revokeObjectURL(photoPreview);
		photoPreview = '';
	}

	async function handlePhotoUpload(e: Event) {
		const target = e.currentTarget as HTMLInputElement;
		const file = target.files?.[0];
		if (!file || uploading || busy || !active() || !personal || discardOpen) return;
		contactError = '';
		const request = uploadBlob(file);
		pendingPhoto = request;
		try {
			const result = await request;
			if (!active() || pendingPhoto !== request) return;
			// The blob becomes readable through the contact only after save.
			const preview = URL.createObjectURL(file);
			resetPhotoUpload();
			photoPreview = preview;
			form.avatar = result.blobId;
		} catch (err) {
			if (active() && pendingPhoto === request) contactError = parseError(err).message;
		} finally {
			if (pendingPhoto === request) pendingPhoto = null;
		}
	}

	// #11 "Forward as business card": export the open contact as a single .vcf,
	// stage it as a blob (same hash+PUT path as any attachment), and hand off to
	// compose as a prefilled attachment. GAL contacts have no owned-contact row to
	// export (guarded by !$isGAL in the footer below).
	async function forwardAsVCard() {
		if (!active() || !personal || !editingContact || !$contacts.includes(editingContact) || busy) return;
		const target = editingContact;
		contactError = '';
		forwarding = true;
		try {
			const res = await httpRequest(`/api/contacts/export/vcf?contactId=${editingContact.id}`);
			const text = await res.text();
			if (!active() || editingContact !== target || !personal) return;
			const displayName = target.displayName || t('contacts.name');
			const file = new File([text], `${displayName}.vcf`, { type: 'text/vcard' });
			const { blobId } = await uploadBlob(file);
			if (!active() || editingContact !== target || !personal) return;
			dismissContact();
			composeStore.open({
				subject: t('contacts.forward_vcard_subject', { name: displayName }),
				attachments: [{ name: file.name, size: file.size, blobId, type: 'text/vcard' }]
			});
		} catch (e) {
			contactError = parseError(e).message;
		} finally {
			forwarding = false;
		}
	}

	async function importFromGAL() {
		if (!active() || !$isGAL || selectedGroupId || !editingContact || busy) return;
		if (!editorBook || editorBook !== $selectedAddressBookId ||
			!$addressBooks.some((book) => book.id === editorBook) || !$galResults.includes(editingContact)) {
			contactError = t('contacts.review.changed');
			return;
		}
		contactError = '';
		importing = true;
		try {
			await createContact({
				addressbookId: editorBook,
				displayName: editingContact.displayName || '',
				firstName: editingContact.firstName || '',
				lastName: editingContact.lastName || '',
				company: editingContact.company || '',
				jobTitle: editingContact.jobTitle || '',
				department: editingContact.department || '',
				...personalContactChannels(editingContact),
				notes: editingContact.notes || ''
			});
			if (!active() || editorBook !== $selectedAddressBookId) return;
			dismissContact();
			await refreshContacts();
		} catch (e) {
			if (active()) contactError = parseError(e).message;
		} finally {
			importing = false;
		}
	}

	// avatarSrc mirrors the OrgChart/DirectoryMemberList blob-avatar pattern, but
	// ContactCard.avatar is `string | ContactAvatar` (a bare blobId or {blobId}) so
	// it narrows first. Empty → Avatar falls back to initials. A non-image/dead blob
	// just fails to load and shows nothing over the initials bg.
	function avatarId(c: ContactCard): string {
		return typeof c.avatar === 'string' ? c.avatar : c.avatar?.blobId || '';
	}

	function avatarSrc(c: ContactCard): string {
		const blobId = avatarId(c);
		return blobId ? `/api/blobs/${blobId}` : '';
	}

	function getPrimaryEmail(contact: ContactCard) {
		// GAL/directory cards carry the full address set in `addresses` (ARCH-004);
		// personal contacts carry `emails`. Prefer the directory primary.
		if (contact.addresses?.length) {
			return normalizeAddresses(contact.addresses, contact.email).primary;
		}
		return contact.emails?.find((e) => e.is_primary || e.type === 'work')?.address
			|| contact.emails?.[0]?.address
			|| contact.email || '';
	}

	// -- Find & merge duplicates --

	async function runFindDuplicates() {
		if (!active() || !personal || acting || duplicateLoading) return;
		showDuplicates = true;
		await scanDuplicates();
	}

	// Reconciliation also runs when the operator has since opened a group or
	// directory. It must not change that selection or reopen a personal view.
	async function scanDuplicates(): Promise<boolean> {
		if (!active() || acting || duplicateLoading) return false;
		const ticket = ++duplicateRequest;
		duplicateLoading = true;
		duplicateFailed = false;
		try {
			await findDuplicates();
			if (!active() || ticket !== duplicateRequest) return false;
			keepChoice = {};
			return true;
		} catch {
			if (active() && ticket === duplicateRequest) duplicateFailed = true;
			return false;
		} finally {
			if (active() && ticket === duplicateRequest) duplicateLoading = false;
		}
	}

	// Rough "how much data does this card carry" score, so the fuller contact is the
	// default keeper (the user can still override with the radio).
	function completeness(c: ContactCard): number {
		let n = (c.emails?.length ?? 0) + (c.phones?.length ?? 0);
		for (const v of [c.firstName, c.lastName, c.company, c.jobTitle, c.department, c.notes]) {
			if (v) n++;
		}
		return n;
	}

	// The chosen keeper id for a cluster: explicit radio pick, else the fullest card.
	function keepFor(cluster: { email: string; contactIds: string[] }): string {
		const picked = keepChoice[cluster.email];
		if (picked && cluster.contactIds.includes(picked)) return picked;
		let best = cluster.contactIds[0];
		let bestScore = -1;
		for (const id of cluster.contactIds) {
			const c = $duplicateContacts[id];
			const s = c ? completeness(c) : 0;
			if (s > bestScore) { bestScore = s; best = id; }
		}
		return best;
	}

	function describeCard(card: ContactCard) {
		return [card.displayName, card.company, getPrimaryEmail(card), '#' + card.id].filter(Boolean).join(' · ');
	}

	function openReview(target: Review) {
		if (busy || uploading || recovery || !active()) return;
		reviewError = '';
		review = target;
	}

	function reviewMerge(cluster: Cluster) {
		const id = keepFor(cluster);
		const other = cluster.contactIds.find((candidate) => candidate !== id);
		const keep = $duplicateContacts[id];
		const drop = other && $duplicateContacts[other];
		if (!keep || !drop) return;
		openReview({
			kind: 'merge',
			cluster: { email: cluster.email, contactIds: [...cluster.contactIds] },
			keep, drop, book: $selectedAddressBookId
		});
	}

	function reviewContact() {
		if (personal && editingContact) openReview({ kind: 'contact', contact: editingContact, book: editorBook });
	}

	function currentReview(target: Review) {
		if (!active() || target !== review || directoryMode) return false;
		if (target.kind === 'group') return get(contactGroups).includes(target.group);
		if (!personal || target.book !== get(selectedAddressBookId)) return false;
		if (target.kind === 'contact') {
			return editingContact === target.contact && get(contacts).includes(target.contact);
		}
		// Read synchronously at the decision boundary, even before a keyed row has re-rendered.
		const latest = get(duplicates).find((entry) => entry.email === target.cluster.email);
		const cards = get(duplicateContacts);
		if (!showDuplicates || !latest || latest.contactIds.length !== target.cluster.contactIds.length ||
			!latest.contactIds.every((id, index) => id === target.cluster.contactIds[index])) return false;
		const keeper = keepFor(latest);
		const other = latest.contactIds.find((id) => id !== keeper);
		return keeper === target.keep.id && other === target.drop.id &&
			cards[keeper] === target.keep && cards[other] === target.drop;
	}

	function cancelReview() {
		if (acting) return;
		review = null;
		reviewError = '';
	}

	function reviewTitle(kind: Review['kind']) {
		if (kind === 'contact') return t('contacts.review.delete');
		if (kind === 'group') return t('contacts.group.delete');
		return t('contacts.review.merge');
	}

	async function decide(target: Review) {
		if (busy || recovery || reviewError || !active()) return;
		if (!currentReview(target)) {
			reviewError = t('contacts.review.changed');
			return;
		}
		acting = true;
		try {
			let refreshFailed = false;
			if (target.kind === 'group') {
				const result = await deleteGroup(target.group.id);
				if (!active()) return;
				if (selectedGroupId === target.group.id) clearGroupSelection();
				refreshFailed = !!result?.refreshFailed;
			} else if (target.kind === 'merge') {
				const result = await merge(target.keep.id, target.drop.id);
				if (!active()) return;
				keepChoice = {};
				refreshFailed = !!result?.refreshFailed;
			} else {
				await deleteContact(target.contact.id);
				if (!active()) return;
				dismissContact();
				await refreshContacts();
				if (!active()) return;
				refreshFailed = !!refreshError;
			}
			review = null;
			navigating = false;
			if (refreshFailed) {
				recovery = { kind: target.kind, confirmed: true };
			} else {
				showToast(t('contacts.review.' + target.kind + 'Done'), { variant: 'success' });
			}
			await tick();
			if (active()) content?.focus();
		} catch (e) {
			if (!active()) return;
			reviewError = parseError(e).message;
			recovery = { kind: target.kind, confirmed: false };
		} finally {
			acting = false;
		}
	}

	async function retryRead() {
		if (!recovery || recovering || !active()) return;
		const pending = recovery;
		recovering = true;
		try {
			if (pending.kind === 'group') {
				await refreshGroups();
				if (groupsFailed) return;
			} else {
				const reading = refreshContacts(true);
				const controller = abortController;
				await reading;
				if (!active() || controller !== abortController || controller?.signal.aborted || refreshError) return;
				if (pending.kind === 'merge') {
					if (!await scanDuplicates()) return;
				} else if (editingContact && !$contacts.includes(editingContact)) {
					const id = editingContact.id;
					const current = $contacts.find((card) => card.id === id);
					if (current) editingContact = current;
					else dismissContact();
				}
			}
			if (active() && pending === recovery) {
				review = null;
				reviewError = '';
				recovery = null;
			}
		} finally {
			if (active() && pending === recovery) recovery = { ...pending, readFailed: true };
			recovering = false;
		}
	}

	async function loadDirectory() {
		const ticket = ++treeRequest;
		dirLoading = true;
		dirError = false;
		try {
			setDirectoryAccountId('-1');
			const nodes = await directoryTree();
			if (active() && treeRequest === ticket) dirNodes = validDepartments(nodes);
		} catch {
			if (active() && treeRequest === ticket) dirError = true;
		} finally {
			if (active() && treeRequest === ticket) dirLoading = false;
		}
	}

	function selectDepartment(id: string) {
		if (!dirNodes.some((node) => node.id === id)) return;
		selectedDeptId = id;
		void showList();
	}

	function toggleDirectoryMode() {
		directoryMode = !directoryMode;
		localStorage.setItem('directoryMode', String(directoryMode));
		if (directoryMode) void browse();
		else void showList();
	}
</script>

{#snippet recoveryNotice()}
	{#if recovery}
		<div class="contacts-error" role="alert">
			<p>{recovery.confirmed ? t('contacts.review.' + recovery.kind + 'Done') : t('contacts.review.unknown')}</p>
			{#if recovery.confirmed || recovery.readFailed}<p>{t('contacts.review.refresh')}</p>{/if}
			<Button variant="secondary" disabled={recovering} onclick={() => void retryRead()}>{t('common.retry')}</Button>
		</div>
	{/if}
{/snippet}

<div class="contacts-shell" class:navigating>
	<PimShell title={t('contacts.title')}>
		{#snippet topbarActions()}
			<div class="scope-toggle">
				<Button variant="secondary" aria-expanded={navigating} onclick={() => navigating ? void showList() : void browse()}>
					{navigating ? t('contacts.nav.back') : t('contacts.nav.browse')}
				</Button>
			</div>
		{/snippet}
		{#snippet sidebar()}
			<nav class="sidebar" aria-label={t('contacts.nav.browse')} tabindex="-1" bind:this={navigation}>
				<div class="mode-toggle">
					<Button variant={directoryMode ? 'secondary' : 'ghost'} aria-pressed={directoryMode} disabled={directoryMode} onclick={toggleDirectoryMode}>
						{t('contacts.nav.directory')}
					</Button>
					<Button variant={directoryMode ? 'ghost' : 'secondary'} aria-pressed={!directoryMode} disabled={!directoryMode} onclick={toggleDirectoryMode}>
						{t('contacts.title')}
					</Button>
				</div>
				{#if directoryMode}
					{#if dirLoading}
						<ListSkeleton label={t('directory.members.loading')} />
					{:else if dirError}
						<div class="contacts-error" role="alert">
							<p>{t('directory.load_error')}</p>
							<Button variant="secondary" onclick={() => void loadDirectory()}>{t('common.retry')}</Button>
						</div>
					{:else if !dirNodes.length}
						<p>{t('directory.tree.empty')}</p>
					{:else}
						<div class="dir-search-bar">
							<Input label={t('directory.tree.search')} value={dirSearch} oninput={(event) => {
								dirSearch = event.currentTarget.value;
								selectedDeptId = null;
							}} />
						</div>
						{#if filteredDirNodes.length}
							<DirectorySidebar nodes={filteredDirNodes} selectedId={selectedDeptId} onsetSelect={selectDepartment} />
						{:else}
							<p role="status">{t('directory.tree.noMatch')}</p>
						{/if}
					{/if}
				{:else}
					<h3>{t('contacts.nav.books')}</h3>
					<ul>
						{#each $addressBooks as ab (ab.id)}
							<li class:active={!$isGAL && !selectedGroupId && $selectedAddressBookId === ab.id}>
								<button type="button" aria-pressed={!$isGAL && !selectedGroupId && $selectedAddressBookId === ab.id} onclick={() => selectAddressBook(ab)}>{ab.name}</button>
							</li>
						{/each}
					</ul>
					<div class="gal-toggle">
						<button type="button" class:active={$isGAL} aria-pressed={$isGAL} onclick={toggleGAL}>{t('contacts.nav.gal')}</button>
					</div>
					<div class="groups-section">
						<div class="groups-head">
							<h3>{t('contacts.groups')}</h3>
							<IconButton label={t('contacts.group.new')} variant="ghost" size="sm" onclick={openCreateGroup}>
								<Icon name="Plus" size={14} />
							</IconButton>
						</div>
						{#if groupsFailed}
							<div role="alert">
								<p>{t('contacts.group.loadFailed')}</p>
								<Button variant="secondary" onclick={() => void refreshGroups()}>{t('common.retry')}</Button>
							</div>
						{:else if $contactGroups.length === 0}
							<p class="groups-empty">{t('contacts.group.empty')}</p>
						{:else}
							<ul class="groups-list">
								{#each $contactGroups as g (g.id)}
									<li class:active={selectedGroupId === g.id}>
										<button type="button" class="group-row" aria-pressed={selectedGroupId === g.id} onclick={() => void selectGroup(g)}>
											<span class="group-name">{g.name}</span>
											<span class="group-count">{t('contacts.group.member_count', { count: String(g.memberCount) })}</span>
										</button>
										<span class="group-actions">
											<IconButton label={t('contacts.group.edit') + ' ' + g.name} variant="ghost" size="sm" onclick={() => openEditGroup(g)}>
												<Icon name="Pencil" size={13} />
											</IconButton>
											<IconButton label={t('contacts.group.delete') + ' ' + g.name} variant="ghost" size="sm" disabled={!!recovery || busy} onclick={() => openReview({ kind: 'group', group: g })}>
												<Icon name="Trash2" size={13} />
											</IconButton>
										</span>
									</li>
								{/each}
							</ul>
						{/if}
					</div>
				{/if}
			</nav>
		{/snippet}

		{#snippet main()}
			<section class="content" bind:this={content} tabindex="-1" aria-label={t('contacts.title')}>
				{#if error}<div role="alert" class="contacts-error">{error}</div>{/if}
				{#if recovery && !review && !contactRecovery}
					{@render recoveryNotice()}
				{:else if directoryMode}
					{#if selectedDepartment}
						<Button variant="ghost" onclick={() => { selectedDeptId = null; void browse(); }}>{t('directory.tree.back')}</Button>
					{/if}
					<h2>{selectedDepartment?.name ?? t('directory.title')}</h2>
					{#if !dirError && !dirLoading && dirNodes.length}
						<DirectoryMemberList departmentId={selectedDepartment ? Number(selectedDepartment.id) : 0} />
					{/if}
				{:else if showDuplicates}
				<div class="dup-view">
					<div class="dup-head">
						<h4>{t('contacts.duplicates.count', { count: String($duplicates.length) })}</h4>
						<Button variant="ghost" size="sm" onclick={() => (showDuplicates = false)}>
							{t('contacts.duplicates.back')}
						</Button>
					</div>
					{#if duplicateFailed}
						<div role="alert" class="contacts-error">
							<p>{t('contacts.duplicates.error')}</p>
							<Button variant="secondary" onclick={() => void runFindDuplicates()}>{t('common.retry')}</Button>
						</div>
					{:else if duplicateLoading}
						<div class="loading-state">
							<Spinner size={20} label={t('contacts.duplicates.title')} />
						</div>
					{:else if $duplicates.length === 0}
						<EmptyState title={t('contacts.duplicates.none')} />
					{:else}
						{#each $duplicates as cluster (cluster.email)}
							{@const members = cluster.contactIds.map((id) => $duplicateContacts[id]).filter(Boolean)}
							{#if members.length >= 2}
								<div class="dup-cluster">
									<div class="dup-email">{cluster.email}</div>
									<div class="dup-members">
										{#each members as m (m.id)}
											<label class="dup-member" class:keep={keepFor(cluster) === m.id}>
												<input
													type="radio"
													name={'keep-' + cluster.email}
													value={m.id}
													checked={keepFor(cluster) === m.id}
													onchange={() => (keepChoice = { ...keepChoice, [cluster.email]: m.id })}
													aria-label={t('contacts.duplicates.keep') + ' ' + describeCard(m)}
												/>
												<Avatar name={m.displayName || ''} src={avatarSrc(m)} size="sm" />
												<div class="info">
													<div class="name">{m.displayName || getPrimaryEmail(m)}</div>
													{#if m.jobTitle || m.company}
														<div class="meta">{[m.jobTitle, m.company].filter(Boolean).join(' · ')}</div>
													{/if}
													<div class="meta">#{m.id}</div>
												</div>
											</label>
										{/each}
									</div>
									<div class="dup-actions">
										<Button variant="primary" size="sm" disabled={acting || !!recovery} onclick={() => reviewMerge(cluster)}>
											{acting ? t('contacts.duplicates.merging') : t('contacts.duplicates.merge')}
										</Button>
									</div>
								</div>
							{/if}
						{/each}
					{/if}
				</div>
				{:else}
					<div class="contact-tools">
						<div class="search-bar">
							<Input bind:value={$searchText} placeholder={t('contacts.search')} aria-label={t('contacts.search')} maxlength={255} size="md" />
						</div>
						<div class="view-toggle">
							<IconButton label={t('contacts.nav.list')} variant={$viewMode === 'list' ? 'outline' : 'ghost'} active={$viewMode === 'list'} onclick={() => viewMode.set('list')}>
								<Icon name="List" size={18} />
							</IconButton>
							<IconButton label={t('contacts.nav.grid')} variant={$viewMode === 'grid' ? 'outline' : 'ghost'} active={$viewMode === 'grid'} onclick={() => viewMode.set('grid')}>
								<Icon name="LayoutGrid" size={18} />
							</IconButton>
						</div>
						{#if personal}
							<Button variant="primary" onclick={openCreateModal}>{t('contacts.editor.new')}</Button>
					<Button variant="secondary" size="md" onclick={() => (showCsvModal = true)}>
							{t('contacts.import_csv')}
						</Button>
						<Button variant="secondary" size="md" onclick={() => { window.location.href = `/api/contacts/export/csv?addressBookId=${encodeURIComponent($selectedAddressBookId || '')}`; }}>
							{t('contacts.export_csv')}
						</Button>
						<Button variant="secondary" size="md" onclick={() => { window.location.href = `/api/contacts/export/vcf?addressBookId=${encodeURIComponent($selectedAddressBookId || '')}`; }}>
							{t('contacts.export_vcf')}
						</Button>
							<Button variant="secondary" onclick={() => void runFindDuplicates()}>{t('contacts.duplicates.find')}</Button>
						{:else}
							<Button variant="ghost" onclick={() => { clearGroupSelection(); isGAL.set(false); }}>{t('contacts.duplicates.back')}</Button>
						{/if}
					</div>
					{#if selectedGroupId && groupFailed}
						{@const group = $contactGroups.find((entry) => entry.id === selectedGroupId)}
						<div class="contacts-error" role="alert">
							<p>{t('contacts.group.loadFailed')}</p>
							{#if group}<Button variant="secondary" onclick={() => void selectGroup(group)}>{t('common.retry')}</Button>{/if}
						</div>
					{:else if !selectedGroupId && refreshError && !acting}
						<div class="contacts-error" role="alert">
							<p>{refreshError}</p>
							<Button variant="secondary" onclick={() => void refreshContacts()}>{t('common.retry')}</Button>
						</div>
					{:else if selectedGroupId ? groupLoading : loading || acting}
					<div class="loading-state">
						<ListSkeleton rows={6} variant={$viewMode === 'grid' ? 'grid' : 'list'} label={t('loading.contacts')} />
					</div>
				{:else if displayedContacts.length === 0}
						<EmptyState title={t('contacts.no_results')} />
				{:else}
					<div class="contact-list" class:grid={$viewMode === 'grid'}>
						{#each displayedContacts as contact (contact.id)}
							<div
								class="contact-card"
								role="button"
								tabindex="0"
								onclick={() => openDetailModal(contact)}
								onkeydown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openDetailModal(contact); } }}
							>
								<Avatar name={contact.displayName || ''} src={avatarSrc(contact)} size="md" />
								<div class="info">
									<div class="name">{contact.displayName}</div>
									<div class="email">
										{getPrimaryEmail(contact)}
										{#if contact.addresses && normalizeAddresses(contact.addresses, contact.email).hasMultiple}
											{@const extra = normalizeAddresses(contact.addresses, contact.email).secondary.length}
											<span class="addr-more">{t('directory.address.more', { count: String(extra) })}</span>
										{/if}
									</div>
									{#if contact.jobTitle}
										<div class="meta">{contact.jobTitle}</div>
									{:else if contact.company}
										<div class="meta">{contact.company}</div>
									{/if}
								</div>
							</div>
						{/each}
					</div>
				{/if}
				{/if}
			</section>
		{/snippet}
	</PimShell>
</div>

	<!-- Create / Edit modal -->
	<Dialog
		open={showModal && modalMode !== 'detail'}
		title={modalMode === 'create' ? t('contacts.editor.new') : t('contacts.editor.edit')}
		onClose={busy ? undefined : closeModal}
		wide
	>
		{#snippet children()}
			<form id={editorId} bind:this={editor} class="contacts-form" novalidate onsubmit={(e) => { e.preventDefault(); void saveContact(); }}>
				{#if contactRecovery}{@render recoveryNotice()}{/if}
				{#if contactError}<div role="alert" class="contacts-error">{contactError}</div>{/if}
				<div class="form-group">
					<label for="contact-photo">{t('contacts.editor.photo')}</label>
					<input id="contact-photo" type="file" accept="image/*" onchange={handlePhotoUpload} disabled={uploading || saving} />
					{#if uploading}
						<span class="upload-text" role="status">{t('contacts.editor.uploading')}</span>
					{/if}
					{#if form.avatar}
						<img src={photoPreview || `/api/blobs/${form.avatar}`} class="preview" alt={t('contacts.editor.preview')} />
					{/if}
				</div>
				<div class="form-row">
					<div class="form-group">
						<Input label={t('contacts.editor.firstName')} bind:value={form.firstName} maxlength={128} error={formErrors.firstName} />
					</div>
					<div class="form-group">
						<Input label={t('contacts.editor.lastName')} bind:value={form.lastName} maxlength={128} error={formErrors.lastName} />
					</div>
				</div>
				<div class="form-group">
					<Input id="contact-displayName" label={t('contacts.editor.displayName')} bind:value={form.displayName} maxlength={255} required error={formErrors.displayName} />
				</div>
				<div class="form-row">
					<div class="form-group">
						<Input label={t('contacts.company')} bind:value={form.company} maxlength={128} error={formErrors.company} />
					</div>
					<div class="form-group">
						<Input label={t('contacts.job_title')} bind:value={form.jobTitle} maxlength={128} error={formErrors.jobTitle} />
					</div>
				</div>
				<div class="form-group">
					<Input label={t('contacts.department')} bind:value={form.department} maxlength={128} error={formErrors.department} />
				</div>
				<div class="form-group">
					<Select label={t('contacts.editor.book')} bind:value={form.addressbookId} options={$addressBooks.map(ab => ({ value: ab.id, label: ab.name }))} />
				</div>
				<div class="form-group">
					<div class="label-row">
						<span>{t('contacts.editor.emails')}</span>
						<IconButton label={t('contacts.editor.addEmail')} variant="ghost" size="sm" onclick={addEmail}>
							<Icon name="Plus" size={14} />
						</IconButton>
					</div>

					{#each form.emails as email, i (email)}
						<div class="multi-row">
							<Select label={t('contacts.editor.emailType', { n: String(i + 1) })} bind:value={email.type} options={typeOptions(false)} />
							<Input label={t('contacts.editor.email', { n: String(i + 1) })} type="email" bind:value={email.address} error={formErrors['email' + i]} />
							{#if form.emails.length > 1}
								<IconButton label={t('contacts.editor.removeEmail', { n: String(i + 1) })} variant="ghost" size="sm" onclick={() => removeEmail(i)}>
									<Icon name="X" size={14} />
								</IconButton>
							{/if}
						</div>
					{/each}
				</div>
				<div class="form-group">
					<div class="label-row">
						<span>{t('contacts.editor.phones')}</span>
						<IconButton label={t('contacts.editor.addPhone')} variant="ghost" size="sm" onclick={addPhone}>
							<Icon name="Plus" size={14} />
						</IconButton>
					</div>

					{#each form.phones as phone, i (phone)}
						<div class="multi-row">
							<Select label={t('contacts.editor.phoneType', { n: String(i + 1) })} bind:value={phone.type} options={typeOptions(true)} />
							<Input label={t('contacts.editor.phone', { n: String(i + 1) })} type="tel" bind:value={phone.number} error={formErrors['phone' + i]} />
							{#if form.phones.length > 1}
								<IconButton label={t('contacts.editor.removePhone', { n: String(i + 1) })} variant="ghost" size="sm" onclick={() => removePhone(i)}>
									<Icon name="X" size={14} />
								</IconButton>
							{/if}
						</div>
					{/each}
				</div>
				<div class="form-group">
					<Textarea label={t('contacts.notes')} bind:value={form.notes} rows={3} maxlength={5000} error={formErrors.notes} />
				</div>
			</form>
		{/snippet}
		{#snippet footer()}
			<div class="form-actions">
				<Button variant="primary" type="submit" form={editorId} disabled={busy || uploading || !!recovery}>
					{saving ? t('contacts.editor.saving') : (modalMode === 'create' ? t('contacts.editor.create') : t('common.save'))}
				</Button>
				{#if modalMode === 'edit'}
					<Button variant="danger" size="sm" disabled={busy || uploading || !!recovery} onclick={reviewContact}>
						{t('common.delete')}
					</Button>
				{/if}
				<Button variant="secondary" disabled={busy} onclick={closeModal}>{t('common.cancel')}</Button>
			</div>
		{/snippet}
	</Dialog>

	<!-- Detail modal -->
	<Dialog
		open={showModal && modalMode === 'detail'}
		title={editingContact?.displayName ?? ''}
		onClose={busy ? undefined : closeModal}
	>
		{#snippet children()}
			<div class="detail-content">
				{#if contactRecovery}{@render recoveryNotice()}{/if}
				{#if contactError}<div role="alert" class="contacts-error">{contactError}</div>{/if}
				<div class="detail-avatar">
					{#if editingContact}
						<Avatar name={editingContact.displayName || ''} src={avatarSrc(editingContact)} size="xl" />
					{/if}
				</div>
				{#if editingContact?.firstName || editingContact?.lastName}
					<div class="detail-row"><span class="label">{t('contacts.name')}</span> {editingContact.firstName} {editingContact.lastName}</div>
				{/if}
				{#if editingContact?.company}
					<div class="detail-row"><span class="label">{t('contacts.company')}</span> {editingContact.company}</div>
				{/if}
				{#if editingContact?.jobTitle}
					<div class="detail-row"><span class="label">{t('contacts.job_title')}</span> {editingContact.jobTitle}</div>
				{/if}
				{#if editingContact?.department}
					<div class="detail-row"><span class="label">{t('contacts.department')}</span> {editingContact.department}</div>
				{/if}
				{#if editingContact?.addresses?.length}
					{@const addr = normalizeAddresses(editingContact.addresses, editingContact.email)}
					<div class="detail-row">
						<span class="label">{t('directory.address.emails')}</span>
						<div class="multi">
							<div class="addr-line">
								<a href="mailto:{addr.primary}">{addr.primary}</a>
								<span class="addr-kind">{t('directory.address.primary')}</span>
							</div>
							{#each addr.secondary as a (a.email)}
								<div class="addr-line">
									<a href="mailto:{a.email}">{a.email}</a>
									<span class="addr-kind">{t(addressKindKey(a.type))}</span>
								</div>
							{/each}
						</div>
					</div>
				{:else if editingContact?.emails?.length}
					<div class="detail-row">
						<span class="label">{t('directory.address.emails')}</span>
						<div class="multi">
							{#each editingContact.emails as e, i (`${e.type}-${e.address}-${i}`)}
								<div>{contactType(e.type)} · {e.address}</div>
							{/each}
						</div>
					</div>
				{/if}
				{#if editingContact && (editingContact.phones?.length || editingContact.phone?.trim())}
					{@const numbers = $isGAL ? personalContactChannels(editingContact).phones : editingContact.phones ?? []}
					<div class="detail-row">
						<span class="label">{t('contacts.editor.phones')}</span>
						<div class="multi">
							{#each numbers as p, i (`${p.type}-${p.number}-${i}`)}
								<div>{contactType(p.type)} · {p.number}</div>
							{/each}
						</div>
					</div>
				{/if}
				{#if editingContact?.notes}
					<div class="detail-row"><span class="label">{t('contacts.notes')}</span> {editingContact.notes}</div>
				{/if}
			</div>
		{/snippet}
		{#snippet footer()}
			<div class="detail-actions">
				{#if personal}
					<Button variant="secondary" size="sm" disabled={busy} onclick={() => openEditModal(editingContact!)}>{t('common.edit')}</Button>
					<Button variant="secondary" size="sm" disabled={forwarding} onclick={forwardAsVCard}>
						{forwarding ? t('contacts.forward_vcard_busy') : t('contacts.forward_vcard')}
					</Button>
					<Button variant="danger" size="sm" disabled={busy || uploading || !!recovery} onclick={reviewContact}>
						{t('common.delete')}
					</Button>
				{/if}
				{#if $isGAL && !selectedGroupId}
					<Button variant="primary" size="sm" disabled={importing} onclick={importFromGAL}>
						{importing ? t('contacts.editor.importing') : t('contacts.editor.addToContacts')}
					</Button>
				{/if}
			</div>
		{/snippet}
	</Dialog>

	<Dialog open={discardOpen} title={t('contacts.editor.discardTitle')} onClose={() => (discardOpen = false)}>
		{#snippet children()}
			<p>{t('contacts.editor.discardPrompt')}</p>
			{#if uploading}<p role="status">{t('contacts.editor.discardUpload')}</p>{/if}
		{/snippet}
		{#snippet footer()}
			<div class="form-actions">
				<Button variant="secondary" onclick={() => (discardOpen = false)}>{t('contacts.editor.keepEditing')}</Button>
				<Button variant="danger" onclick={dismissContact}>{t('contacts.editor.discard')}</Button>
			</div>
		{/snippet}
	</Dialog>

	{#if review}
		{@const target = review}
		<Dialog
			open={true}
			title={reviewTitle(target.kind)}
			focusableBody={true}
			onClose={acting || recovering ? undefined : cancelReview}
		>
			{#snippet children()}
				{#if target.kind === 'merge'}
					<p>{t('contacts.review.keep')} <strong>{describeCard(target.keep)}</strong></p>
					<p>{t('contacts.review.remove')} <strong>{describeCard(target.drop)}</strong></p>
					<p>{t('contacts.review.effects')}</p>
					{#if target.cluster.contactIds.length > 2}
						<p>{t('contacts.review.others', { n: String(target.cluster.contactIds.length - 2) })}</p>
					{/if}
				{:else if target.kind === 'contact'}
					<p><strong>{describeCard(target.contact)}</strong></p>
					<p>{t('contacts.review.contactWarning')}</p>
				{:else}
					<p><strong>{target.group.name}</strong></p>
					<p>{t('contacts.review.groupWarning')}</p>
				{/if}
				{#if reviewError}
					<div role="alert" class="contacts-error">
						<p>{reviewError}</p>
						{#if recovery}
							<p>{t('contacts.review.unknown')}</p>
							{#if recovery.readFailed}<p>{t('contacts.review.refresh')}</p>{/if}
							<Button variant="secondary" disabled={recovering} onclick={() => void retryRead()}>{t('common.retry')}</Button>
						{/if}
					</div>
				{/if}
			{/snippet}
			{#snippet footer()}
				<div class="form-actions">
					<Button variant="secondary" disabled={acting || recovering} onclick={cancelReview}>{t('common.cancel')}</Button>
					<Button variant="danger" disabled={acting || !!reviewError} onclick={() => void decide(target)}>
						{acting ? t(target.kind === 'merge' ? 'contacts.duplicates.merging' : 'contacts.review.deleting') : reviewTitle(target.kind)}
					</Button>
				</div>
			{/snippet}
		</Dialog>
	{/if}

	<!-- Personal contact group create/edit modal (A4) -->
	<ContactGroupModal
		open={showGroupModal}
		group={editingGroup}
		onClose={() => (showGroupModal = false)}
		onSaved={() => { if (selectedGroupId && editingGroup) selectGroup(editingGroup); }}
	/>

	<!-- CSV import modal (A4) -->
	<CsvImportModal
		open={showCsvModal}
		addressBookId={$selectedAddressBookId || ''}
		onClose={() => (showCsvModal = false)}
		onDone={onCsvDone}
	/>

<style>
	.contacts-shell {
		height: 100%;
		min-height: 0;
		overflow-wrap: anywhere;
	}

	.scope-toggle {
		display: none;
	}

	.content {
		min-width: 0;
		overflow-wrap: anywhere;
	}

	.content h2 {
		font-size: var(--text-lg);
		margin: var(--space-3) var(--space-4);
	}

	.contact-tools {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-3) var(--space-4);
	}

	.contacts-error {
		color: var(--danger-fg);
		padding: var(--space-2) var(--space-4);
		margin: 0;
		background: var(--danger-bg);
		font-size: var(--text-sm);
	}
	.sidebar {
		padding: var(--space-4);
	}
	.sidebar h3 {
		font-size: var(--text-sm);
		text-transform: uppercase;
		letter-spacing: var(--tracking-caps);
		color: var(--text-caption);
		margin: 0 0 var(--space-2);
	}
	.sidebar ul {
		list-style: none;
		padding: 0;
		margin: 0;
	}
	.sidebar li {
		margin-bottom: var(--space-1);
	}
	.sidebar li.active button {
		background: var(--surface-selected);
		font-weight: var(--weight-semibold);
	}
	.sidebar button {
		width: 100%;
		text-align: left;
		background: none;
		border: none;
		padding: var(--space-2) var(--space-2);
		border-radius: var(--radius-sm);
		cursor: pointer;
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.sidebar button:hover {
		background: var(--surface-hover);
	}
	.gal-toggle {
		margin-top: var(--space-4);
		padding-top: var(--space-4);
		border-top: 1px solid var(--border-default);
	}
	.gal-toggle button {
		width: 100%;
		padding: var(--space-2);
		background: var(--surface-sunken);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		cursor: pointer;
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.gal-toggle button.active {
		background: var(--accent);
		color: var(--text-inverse);
		border-color: var(--accent);
	}
	.groups-section {
		margin-top: var(--space-4);
		padding-top: var(--space-4);
		border-top: 1px solid var(--border-default);
	}
	.groups-head {
		display: flex;
		align-items: center;
		justify-content: space-between;
	}
	.groups-head h3 {
		font-size: var(--text-sm);
		text-transform: uppercase;
		letter-spacing: var(--tracking-caps);
		color: var(--text-caption);
		margin: 0;
	}
	.groups-empty {
		font-size: var(--text-sm);
		color: var(--text-caption);
		margin: var(--space-2) 0 0;
	}
	.groups-list {
		list-style: none;
		margin: var(--space-1) 0 0;
		padding: 0;
	}
	.groups-list li {
		display: flex;
		align-items: center;
		gap: var(--space-1);
		border-radius: var(--radius-sm);
	}
	.groups-list li.active {
		background: var(--surface-selected);
	}
	.group-row {
		flex: 1;
		min-width: 0;
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		text-align: left;
		background: none;
		border: none;
		padding: var(--space-1) var(--space-2);
		cursor: pointer;
		color: var(--text-primary);
	}
	.group-row:hover {
		background: var(--surface-hover);
		border-radius: var(--radius-sm);
	}
	.group-name {
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	.group-count {
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.group-actions {
		display: flex;
		gap: var(--space-0-5);
	}
	.search-bar {
		flex: 1 1 24ch;
		min-width: 0;
	}
	.view-toggle {
		display: flex;
		gap: var(--space-1);
	}
	.contact-list {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		padding: 0 var(--space-4) var(--space-4);
	}
	.contact-list.grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(min(100%, 30ch), 1fr));
	}
	.contact-card {
		display: flex;
		gap: var(--space-3);
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		cursor: pointer;
		align-items: center;
	}
	.contact-card:hover {
		background: var(--surface-hover);
	}
	.info {
		flex: 1;
		min-width: 0;
	}
	.name {
		font-weight: var(--weight-medium);
		font-size: var(--text-md);
		color: var(--text-primary);
	}
	.email {
		font-size: var(--text-sm);
		color: var(--text-caption);
		overflow-wrap: anywhere;
	}
	.addr-more {
		margin-left: var(--space-1);
		font-size: var(--text-2xs);
		color: var(--text-accent);
		white-space: nowrap;
	}
	.meta {
		font-size: var(--text-sm);
		color: var(--text-caption);
	}
	.loading-state {
		display: flex;
		align-items: center;
		justify-content: center;
		padding: var(--space-8);
	}

	/* Find & merge duplicates */
	.dup-view {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		padding: 0 var(--space-4) var(--space-4);
	}
	.dup-head {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		align-items: center;
		justify-content: space-between;
	}
	.dup-head h4 {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.dup-cluster {
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		padding: var(--space-3);
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.dup-email {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.dup-members {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.dup-member {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-2);
		border: 1px solid transparent;
		border-radius: var(--radius-sm);
		cursor: pointer;
	}
	.dup-member:hover {
		background: var(--surface-hover);
	}
	.dup-member.keep {
		border-color: var(--accent);
		background: var(--surface-selected);
	}
	.dup-actions {
		display: flex;
		justify-content: flex-end;
	}

	/* Form */
	.contacts-form {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.form-group {
		display: flex;
		flex-direction: column;
	}
	.form-group > label {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		margin-bottom: var(--space-1);
	}
	.form-row {
		display: flex;
		gap: var(--space-2);
	}
	.form-row .form-group {
		flex: 1;
		min-width: 0;
	}
	.form-actions {
		display: flex;
		flex-wrap: wrap;
		min-width: 0;
		gap: var(--space-2);
		justify-content: flex-end;
	}
	.multi-row {
		display: flex;
		gap: var(--space-1);
		align-items: flex-start;
	}
	.multi-row :global(.sj-select-wrap) {
		flex: 0 1 16ch;
		min-width: 0;
	}
	.multi-row :global(.sj-field) {
		flex: 1;
		min-width: 0;
	}
	.multi-row :global(.sj-iconbtn) {
		align-self: center;
	}
	.preview {
		width: var(--space-16);
		height: var(--space-16);
		border-radius: 50%;
		object-fit: cover;
		margin-top: var(--space-1);
	}
	.upload-text {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.detail-content {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.detail-avatar {
		margin-bottom: var(--space-3);
	}
	.detail-row {
		font-size: var(--text-md);
		line-height: var(--leading-normal);
	}
	.detail-row .label {
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.detail-actions {
		display: flex;
		flex-wrap: wrap;
		min-width: 0;
		gap: var(--space-2);
		justify-content: flex-end;
	}
	.multi {
		margin-top: var(--space-1);
	}
	.addr-line {
		display: flex;
		align-items: baseline;
		gap: var(--space-2);
		min-width: 0;
	}
	.addr-line a {
		color: var(--text-accent);
		text-decoration: none;
		overflow-wrap: anywhere;
	}
	.addr-line a:hover {
		text-decoration: underline;
	}
	.addr-kind {
		flex: none;
		font-size: var(--text-2xs);
		text-transform: uppercase;
		letter-spacing: var(--tracking-caps);
		color: var(--text-caption);
	}
	.label-row {
		display: flex;
		align-items: center;
		justify-content: space-between;
	}
	.label-row > span {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
	}
	.mode-toggle {
		margin-bottom: var(--space-3);
		border-bottom: 1px solid var(--border-default);
		padding-bottom: var(--space-3);
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1);
	}
	.dir-search-bar {
		padding: var(--space-2) 0;
	}
	.contacts-shell button:focus-visible,
	.contacts-shell [role="button"]:focus-visible,
	.sidebar:focus-visible,
	.content:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@container (width < 768px) {
		.scope-toggle {
			display: block;
		}

		.contacts-shell.navigating :global(.pim-sidebar) {
			display: flex;
			flex-direction: column;
			width: 100%;
			border: none;
		}

		.contacts-shell.navigating :global(.pim-main) {
			display: none;
		}
	}

	@media (max-width: 767px), (pointer: coarse) {
		.contacts-shell :global(button),
		.contacts-shell :global(input:not([type="radio"])),
		.form-actions :global(button),
		.detail-actions :global(button),
		.contacts-form :global(button),
		.contacts-form :global(input),
		.contacts-form :global(select),
		.dup-member {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}

		.contacts-shell :global(.sj-btn),
		.form-actions :global(.sj-btn),
		.detail-actions :global(.sj-btn) {
			height: auto;
			max-width: 100%;
			white-space: normal;
			overflow-wrap: anywhere;
		}

		.contacts-form input[type="file"] {
			width: 100%;
		}
	}

	@media (max-width: 520px) {
		.form-row,
		.multi-row {
			flex-direction: column;
			align-items: stretch;
			gap: var(--space-2);
		}

		.multi-row :global(.sj-select-wrap) {
			flex-basis: auto;
		}

		.multi-row {
			padding-block: var(--space-2);
			border-block-end: 1px solid var(--border-default);
		}
	}

	@media (forced-colors: active) {
		.contacts-shell button:focus-visible,
		.contacts-shell [role="button"]:focus-visible,
		.sidebar:focus-visible,
		.content:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: -2px;
		}

		.dup-member.keep {
			border-color: Highlight;
		}
	}
</style>
