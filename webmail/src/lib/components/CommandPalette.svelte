<svelte:options runes={true} />

<script lang="ts">
	import { getAbortSignal } from 'svelte';
	import { SvelteURLSearchParams } from 'svelte/reactivity';
	import { migrationAccess } from '../../routes/settings/migration/migrationAccess';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { t } from '$lib/i18n';
	import { getDelegatedAccounts } from '$lib/jmap/client';
	import { requestTour } from '$lib/onboarding/tour.svelte';
	import { focusTrap } from '$lib/actions/focusTrap';
	import { adminConsoles as adminConsolesStore, adminPermissions, user } from '$lib/stores/auth';
	import { effectiveCaps, jmapSession } from '$lib/stores/session';
	import { composeStore, MAX_COMPOSE_SESSIONS, type ComposeOpts } from '$lib/stores/compose';
	import { showToast } from '$lib/components/ui';
	import { adminNavigation } from '$lib/admin/guard';
	import { GUEST_APPS, RAIL_APPS, type AdminConsoleId } from '$lib/nav/navConfig';
	import { formatShortcutById, isApplePlatform } from '$lib/shortcuts/registry';
	import type { AppId } from '$lib/types/jmap';
	import Icon, { type IconName } from './Icon.svelte';

	type Category = 'compose' | 'navigation' | 'actions' | 'admin' | 'settings';

	export interface CommandAction {
		label: string;
		icon: IconName;
		shortcut: string;
		category: Category;
		keywords?: readonly string[];
		action: () => void;
	}

	interface Props {
		open: boolean;
		actions?: CommandAction[];
		onclose?: () => void;
		guest?: boolean;
		enabledApps?: AppId[];
		adminConsoles?: AdminConsoleId[];
		onShowShortcuts?: () => void;
		apple?: boolean;
	}

	let {
		open = false,
		actions,
		onclose,
		guest = false,
		enabledApps,
		adminConsoles,
		onShowShortcuts,
		apple = isApplePlatform(),
	}: Props = $props();

	const CATEGORY_ORDER: readonly Category[] = ['compose', 'navigation', 'actions', 'admin', 'settings'];

	const APP_KEYWORDS: Record<AppId, readonly string[]> = {
		mail: ['mail', 'inbox', 'email', '邮件', '收件箱', 'e-mail', 'posteingang'],
		calendar: ['calendar', 'events', 'schedule', '日历', '日程', 'kalender', 'termine'],
		contacts: ['contacts', 'people', 'address book', '联系人', '通讯录', 'kontakte'],
		tasks: ['tasks', 'todo', 'checklist', '任务', '待办', 'aufgaben'],
		notes: ['notes', 'notebooks', '笔记', 'notizen'],
		approvals: ['approvals', 'requests', 'workflow', '审批', 'genehmigungen'],
		drive: ['drive', 'files', 'documents', 'cloud', '云盘', '文件', 'dateien'],
		chat: ['chat', 'messages', 'channels', '聊天', '消息', 'nachrichten'],
		meet: ['meet', 'video', 'call', 'meeting', '会议', '视频', 'besprechung'],
	};

	const ADMIN_KEYWORDS: Record<AdminConsoleId, readonly string[]> = {
		mail: ['admin', 'mail admin', '邮件后台', '邮件管理', 'mail-verwaltung'],
		system: ['admin', 'system', 'settings', '系统', '系统管理', 'systemverwaltung'],
		logs: ['admin', 'logs', 'threats', 'audit', '日志', '威胁', '审计', 'protokolle', 'bedrohungen'],
		auth: ['admin', 'auth', 'authentication', '认证', '认证后台', 'auth-verwaltung'],
		access: ['admin', 'access', 'roles', 'permissions', '访问控制', '权限', 'zugriff', 'rollen'],
	};

	let guestSession = $derived(guest || $user?.accountType === 'guest' || $jmapSession?.isGuest === true);
	let modKHint = $derived(formatShortcutById('global.command_palette', apple));

	let resolvedEnabledApps = $derived<AppId[]>(
		guestSession
			? (enabledApps ?? ($jmapSession?.effectiveCapabilities ? $effectiveCaps.enabledApps : ['chat'])).filter(
					(app) => GUEST_APPS.includes(app)
				)
			: (enabledApps ?? $effectiveCaps.enabledApps)
	);

	let resolvedAdminConsoles = $derived<AdminConsoleId[]>(
		guestSession ? [] : (adminConsoles ?? ($user?.isAdmin ? $adminConsolesStore : []))
	);

	function activeMailboxId() {
		return /^\/inbox\/?$/.test(page.url.pathname) ? page.url.searchParams.get('mbx') : null;
	}

	function folderAction(folder: 'inbox' | 'sent' | 'drafts' | 'starred') {
		const session = $jmapSession;
		const path = page.url.pathname;
		const mailbox = activeMailboxId();
		return () => {
			if (session !== $jmapSession || path !== page.url.pathname || mailbox !== activeMailboxId() ||
				guestSession || !resolvedEnabledApps.includes('mail') || mailbox === '') return;
			const mounted = /^\/inbox\/?$/.test(path);
			if (!mounted && folder === 'inbox') {
				void goto('/inbox');
				return;
			}
			const params = new SvelteURLSearchParams(mounted ? page.url.searchParams : undefined);
			// A folder selection retires the previous thread, keeping the
			// workspace and unrelated parameters intact.
			params.delete('t');
			params.set('folder', folder);
			void goto('/inbox?' + params.toString() + (mounted ? page.url.hash : ''));
		};
	}

	// Only an unscoped workspace can open a personal composer. Resolve shared
	// identities from the same discovery and grants as the inbox.
	let composeAction = $state<(() => void) | null>(null);
	$effect(() => {
		composeAction = null;
		if (!open || actions || guestSession || !resolvedEnabledApps.includes('mail')) return;
		const session = $jmapSession;
		const mailboxId = activeMailboxId();
		const signal = getAbortSignal();

		function offerCompose(opts: ComposeOpts) {
			if (signal.aborted) return;
			composeAction = () => {
				// A previous option can still receive a click before the next render.
				if (signal.aborted || session !== $jmapSession || mailboxId !== activeMailboxId()) return;
				if (composeStore.open(opts) === null) {
					showToast(t('compose.cap_reached', { n: String(MAX_COMPOSE_SESSIONS) }));
				}
			};
		}

		if (mailboxId === null) {
			offerCompose({});
			return;
		}
		if (!mailboxId || !session) return;
		void getDelegatedAccounts(session).catch(() => []).then((accounts) => {
			const account = accounts.find((a) => a.id === mailboxId);
			if (!account || typeof account.name !== 'string' || !account.name.trim()) return;
			// Full access permits drafts. A send-only delegate can still compose.
			const { grants } = account;
			if (grants.includes('full_access') || grants.includes('send_as') || grants.includes('send_on_behalf')) {
				offerCompose({ accountId: account.id, from: account.name });
			}
		});
	});

	function focusMailSearch() {
		const el = document.querySelector<HTMLInputElement>('input[data-mail-search]');
		if (el) {
			// Run on the next frame after focusTrap.destroy() restores the pre-palette trigger.
			requestAnimationFrame(() => {
				el.focus();
				el.select();
			});
		} else {
			void goto('/inbox');
		}
	}

	function guestActions(): CommandAction[] {
		const guestNav: Partial<Record<AppId, CommandAction>> = {
			chat: {
				label: t('app.chat'),
				icon: 'MessageSquare',
				shortcut: '',
				category: 'navigation',
				keywords: APP_KEYWORDS.chat,
				action: () => void goto('/chat'),
			},
			meet: {
				label: t('app.meet'),
				icon: 'Video',
				shortcut: '',
				category: 'navigation',
				keywords: APP_KEYWORDS.meet,
				action: () => void goto('/meet'),
			},
		};
		return resolvedEnabledApps.flatMap((app) => (guestNav[app] ? [guestNav[app]!] : []));
	}

	function defaultActions(): CommandAction[] {
		const list: CommandAction[] = [];
		const hasMail = resolvedEnabledApps.includes('mail');

		if (hasMail && composeAction) {
			list.push({
				label: t('inbox.compose'),
				icon: 'Pencil',
				shortcut: formatShortcutById('mail.compose', apple),
				category: 'compose',
				keywords: ['compose', 'new email', 'write', 'draft', '写邮件', '新建邮件', 'verfassen', 'neue nachricht'],
				action: composeAction,
			});
		}

		if (hasMail) {
			list.push(
				{
					label: t('tags.Inbox'),
					icon: 'Inbox',
					shortcut: '',
					category: 'navigation',
					keywords: ['inbox', 'mail', 'email', '收件箱', '邮件', 'posteingang', 'e-mail'],
					action: folderAction('inbox'),
				},
				{
					label: t('tags.Sent'),
					icon: 'Send',
					shortcut: '',
					category: 'navigation',
					keywords: ['sent', 'outbox', '已发送', 'gesendet'],
					action: folderAction('sent'),
				},
				{
					label: t('tags.Drafts'),
					icon: 'FileText',
					shortcut: '',
					category: 'navigation',
					keywords: ['drafts', '草稿', 'entwürfe'],
					action: folderAction('drafts'),
				},
			);
			if (activeMailboxId() === null) {
				list.push({
					label: t('tags.Starred'),
					icon: 'Star',
					shortcut: '',
					category: 'navigation',
					keywords: ['starred', 'flagged', '星标', 'markiert'],
					action: folderAction('starred'),
				});
			}
		}

		for (const app of RAIL_APPS) {
			if (app.id === 'mail') continue;
			if (!resolvedEnabledApps.includes(app.id)) continue;
			list.push({
				label: t(`app.${app.id}`),
				icon: app.icon,
				shortcut: '',
				category: 'navigation',
				keywords: APP_KEYWORDS[app.id],
				action: () => void goto(app.path),
			});
		}

		// Scheduled has no message search field. Recheck on each palette open.
		const scheduled = open && typeof document !== 'undefined' && document.querySelector('[data-mail-scheduled]');
		if (hasMail && !scheduled) {
			list.push({
				label: t('command_palette.search_mail'),
				icon: 'Search',
				shortcut: formatShortcutById('mail.search', apple),
				category: 'actions',
				keywords: ['search', 'search mail', 'find', '搜索邮件', '搜索', 'e-mails suchen', 'suchen'],
				action: focusMailSearch,
			});
		}

		list.push({
			label: t('command_palette.keyboard_shortcuts'),
			icon: 'HelpCircle',
			shortcut: formatShortcutById('global.shortcuts', apple),
			category: 'actions',
			keywords: ['keyboard', 'shortcuts', 'hotkeys', 'help', '键盘快捷键', '快捷键', 'tastaturkürzel', 'kurzbefehle'],
			action: () => onShowShortcuts?.(),
		});

		for (const admin of adminNavigation(resolvedAdminConsoles, $adminPermissions).destinations) {
			list.push({
				label: t(`admin.console.${admin.id}`),
				icon: admin.icon,
				shortcut: '',
				category: 'admin',
				keywords: ADMIN_KEYWORDS[admin.id],
				action: () => void goto(admin.path),
			});
		}

		list.push({
			label: t('app.settings'),
			icon: 'Settings',
			shortcut: '',
			category: 'settings',
			keywords: ['settings', 'preferences', '设置', '偏好', 'einstellungen'],
			action: () => void goto('/settings'),
		});

		for (const path of ['notifications', 'about', 'migration']) {
			if (path === 'migration' && (!hasMail || !$migrationAccess.ready || $migrationAccess.denied)) continue;
			list.push({
				label: t('shell.page.settings_' + path),
				icon: 'Settings',
				shortcut: '',
				category: 'settings',
				keywords: [path, 'settings', '设置', 'einstellungen'],
				action: () => void goto('/settings/' + path),
			});
		}

		if (hasMail) {
			list.push({
				label: t('onboarding.show_tour'),
				icon: 'Sparkles',
				shortcut: '',
				category: 'settings',
				keywords: ['tour', 'welcome', 'onboarding', 'guide', '欢迎引导', '引导', 'willkommenstour', 'tour'],
				action: () => {
					void goto('/inbox');
					requestTour(true);
				},
			});
		}

		return list;
	}

	let search = $state('');
	let selectedIndex = $state(0);
	let inputEl: HTMLInputElement | undefined = $state();
	let dialogEl: HTMLDivElement | undefined = $state();

	const uid = $props.id();
	const titleId = `cmdpalette-${uid}-title`;
	const listboxId = `cmdpalette-${uid}-listbox`;

	// Ignore even caller-supplied actions for a guest: custom member commands must
	// never bypass the constrained-shell projection.
	let resolvedActions = $derived(guestSession ? guestActions() : (actions ?? defaultActions()));

	function matchesQuery(action: CommandAction, query: string): boolean {
		if (action.label.toLowerCase().includes(query)) return true;
		return action.keywords?.some((kw) => kw.toLowerCase().includes(query)) ?? false;
	}

	let filtered = $derived.by(() => {
		const q = search.trim().toLowerCase();
		const matched = q === '' ? resolvedActions : resolvedActions.filter((a) => matchesQuery(a, q));
		// Order deterministically by category so keyboard index matches rendered sections.
		const buckets = new Map<Category, CommandAction[]>();
		for (const cat of CATEGORY_ORDER) buckets.set(cat, []);
		for (const item of matched) {
			buckets.get(item.category)?.push(item);
		}
		const ordered: CommandAction[] = [];
		for (const cat of CATEGORY_ORDER) {
			ordered.push(...(buckets.get(cat) ?? []));
		}
		return ordered;
	});

	let groupedSections = $derived.by(() => {
		const groups: Array<{ category: Category; items: Array<{ action: CommandAction; index: number }> }> = [];
		let idx = 0;
		for (const cat of CATEGORY_ORDER) {
			const items: Array<{ action: CommandAction; index: number }> = [];
			while (idx < filtered.length && filtered[idx].category === cat) {
				items.push({ action: filtered[idx], index: idx });
				idx++;
			}
			if (items.length > 0) {
				groups.push({ category: cat, items });
			}
		}
		return groups;
	});

	let activeOptionId = $derived(
		filtered.length > 0 && selectedIndex >= 0 && selectedIndex < filtered.length
			? `${uid}-opt-${selectedIndex}`
			: undefined
	);

	let prevSearch = '';
	$effect(() => {
		if (search !== prevSearch) {
			prevSearch = search;
			selectedIndex = 0;
		}
	});

	$effect(() => {
		if (filtered.length === 0) {
			selectedIndex = 0;
		} else if (selectedIndex >= filtered.length) {
			selectedIndex = filtered.length - 1;
		}
	});

	$effect(() => {
		if (!open || filtered.length === 0) return;
		const id = `${uid}-opt-${selectedIndex}`;
		document.getElementById(id)?.scrollIntoView?.({ block: 'nearest' });
	});

	function handleKeydown(e: KeyboardEvent) {
		const toggle = (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k';
		// Keep even ignored toggles away from the layout's document listener.
		if (toggle) e.stopPropagation();
		if (e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
		if (toggle) {
			e.preventDefault();
			onclose?.();
			return;
		}
		if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
			e.preventDefault();
			if (filtered.length === 0) return;
			const step = e.key === 'ArrowDown' ? 1 : -1;
			selectedIndex = Math.max(0, Math.min(selectedIndex + step, filtered.length - 1));
			if (e.target instanceof HTMLButtonElement && activeOptionId) {
				document.getElementById(activeOptionId)?.focus();
			}
			return;
		}
		if (e.key === 'Enter' && e.target === inputEl && filtered[selectedIndex]) {
			e.preventDefault();
			selectAction(filtered[selectedIndex]);
		}
	}

	function selectAction(act: CommandAction) {
		act.action();
		onclose?.();
	}

	function onOverlayClick(e: MouseEvent) {
		if (e.target === dialogEl) {
			onclose?.();
		}
	}

	$effect(() => {
		if (!open) return;
		search = '';
		prevSearch = '';
		selectedIndex = 0;
		const raf = requestAnimationFrame(() => inputEl?.focus());
		return () => cancelAnimationFrame(raf);
	});
</script>

{#if open}
	<div
		class="command-overlay"
		role="presentation"
		bind:this={dialogEl}
		onclick={onOverlayClick}
	>
		<div
			class="command-palette"
			role="dialog"
			aria-modal="true"
			aria-labelledby={titleId}
			tabindex="-1"
			use:focusTrap={{ onEscape: () => onclose?.() }}
			onkeydown={handleKeydown}
		>
			<h2 id={titleId} class="sr-only">{t('command_palette.title')}</h2>
			<div class="search-bar">
				<Icon name="Search" size={16} strokeWidth={1.75} />
				<input
					bind:this={inputEl}
					type="text"
					role="combobox"
					aria-autocomplete="list"
					aria-expanded="true"
					aria-controls={listboxId}
					aria-activedescendant={activeOptionId}
					aria-label={t('command_palette.title')}
					placeholder={t('command_palette.placeholder')}
					bind:value={search}
					class="search-input"
				/>
				<div class="search-hints" aria-hidden="true">
					<kbd class="escape-hint">{modKHint}</kbd>
					<kbd class="escape-hint">{t('command_palette.esc_hint')}</kbd>
				</div>
			</div>
			<div
				id={listboxId}
				class="actions-list"
				role="listbox"
				aria-label={t('command_palette.results_label')}
			>
				{#each groupedSections as group (group.category)}
					<div class="category-group" role="group" aria-labelledby={`${uid}-cat-${group.category}`}>
						<div id={`${uid}-cat-${group.category}`} class="category-heading" role="presentation">
							{t(`command_palette.category.${group.category}`)}
						</div>
						{#each group.items as item (item.index)}
							<button
								id={`${uid}-opt-${item.index}`}
								role="option"
								aria-selected={item.index === selectedIndex}
								class="action-item"
								class:selected={item.index === selectedIndex}
								onclick={() => selectAction(item.action)}
								onfocus={() => (selectedIndex = item.index)}
								onmouseenter={() => {
									if (document.activeElement === inputEl) selectedIndex = item.index;
								}}
								type="button"
							>
								<Icon name={item.action.icon} size={18} strokeWidth={1.75} />
								<span class="action-label">{item.action.label}</span>
								{#if item.action.shortcut}
									<kbd class="action-shortcut">{item.action.shortcut}</kbd>
								{/if}
							</button>
						{/each}
					</div>
				{/each}
				{#if filtered.length === 0}
					<div class="no-results" role="status">{t('command_palette.empty')}</div>
				{/if}
			</div>
		</div>
	</div>
{/if}

<style>
	.command-overlay {
		position: fixed;
		inset: 0;
		z-index: 1000;
		display: flex;
		align-items: flex-start;
		justify-content: center;
		padding-top: 20vh;
		background: var(--scrim);
		animation: cmd-fade-in var(--duration-fast) var(--ease-out);
	}

	.command-palette {
		width: 560px;
		max-width: 90vw;
		max-height: 480px;
		background: var(--surface-raised);
		border: 1px solid var(--border-strong);
		border-radius: var(--radius-lg);
		box-shadow: var(--shadow-lg);
		overflow: hidden;
		display: flex;
		flex-direction: column;
		font-family: var(--font-sans);
		outline: none;
		animation: cmd-enter var(--duration-base) var(--ease-out);
	}

	@keyframes cmd-fade-in {
		from { opacity: 0; }
		to { opacity: 1; }
	}

	@keyframes cmd-enter {
		from { opacity: 0; transform: translateY(-4px); }
		to { opacity: 1; transform: none; }
	}

	@media (prefers-reduced-motion: reduce) {
		.command-overlay,
		.command-palette {
			animation: none;
		}
	}

	.search-bar {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-3) var(--space-4);
		border-bottom: 1px solid var(--border-default);
		color: var(--text-caption);
	}

	.search-input {
		flex: 1;
		border: none;
		background: transparent;
		outline: none;
		font-size: var(--text-md);
		color: var(--text-primary);
		font-family: inherit;
	}

	.search-input::placeholder {
		color: var(--text-caption);
	}

	.search-hints {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		flex-shrink: 0;
	}

	.escape-hint {
		font-size: var(--text-xs);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		color: var(--text-caption);
		font-family: var(--font-mono);
		font-weight: var(--weight-medium);
	}

	.actions-list {
		overflow-y: auto;
		padding: var(--space-2);
		flex: 1;
	}

	.category-group + .category-group {
		margin-top: var(--space-2);
	}

	.category-heading {
		padding: var(--space-1) var(--space-3);
		font-size: var(--text-xs);
		font-weight: var(--weight-semibold);
		color: var(--text-caption);
		letter-spacing: var(--tracking-caps);
		text-transform: uppercase;
	}

	.action-item {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		width: 100%;
		padding: var(--space-2) var(--space-3);
		border: none;
		border-radius: var(--radius-md);
		background: transparent;
		color: var(--text-secondary);
		font-size: var(--text-sm);
		cursor: pointer;
		font-family: inherit;
		text-align: left;
		transition: background var(--duration-fast) var(--ease-out);
	}

	.action-item:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.action-item:hover,
	.action-item.selected {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
	}

	.action-label {
		flex: 1;
		font-weight: var(--weight-medium);
	}

	.action-shortcut {
		font-size: var(--text-xs);
		padding: var(--space-1) var(--space-2);
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		border: 1px solid var(--border-subtle);
		color: var(--text-caption);
		font-family: var(--font-mono);
		font-weight: var(--weight-medium);
	}

	.no-results {
		padding: var(--space-10) var(--space-5);
		text-align: center;
		color: var(--text-caption);
		font-size: var(--text-sm);
	}
</style>
