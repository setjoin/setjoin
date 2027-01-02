// Reusable Dialog-backed unsaved-edits guard for Admin & Settings forms.
// Intercepts in-app SvelteKit navigation via `beforeNavigate` (cancelling and
// opening a localized <Dialog> that resumes via `goto` on confirmation) and
// browser tab/reload navigation via `beforeunload`. Safe when `$app/navigation`
// is partially mocked in unit tests.

import { onMount } from 'svelte';
import { browser } from '$app/environment';
import * as appNavigation from '$app/navigation';
import { t } from '$lib/i18n';

type BeforeNavigateFn = typeof import('$app/navigation').beforeNavigate;
type GotoFn = typeof import('$app/navigation').goto;

function getNavExport<T>(name: 'beforeNavigate' | 'goto'): T | undefined {
	try {
		if (!Object.prototype.hasOwnProperty.call(appNavigation, name)) return undefined;
		const val = (appNavigation as Record<string, unknown>)[name];
		return typeof val === 'function' ? (val as T) : undefined;
	} catch {
		return undefined;
	}
}

export interface UnsavedGuardOptions {
	title?: string;
	message?: string;
	stayLabel?: string;
	leaveLabel?: string;
}

export interface UnsavedGuardState {
	readonly open: boolean;
	readonly title: string;
	readonly message: string;
	readonly stayLabel: string;
	readonly leaveLabel: string;
	stay: () => void;
	leave: () => Promise<void>;
}

/**
 * Register unsaved-changes protection for the calling Svelte component.
 * Must be called during component setup (registers `beforeNavigate` and `onMount`).
 */
export function useUnsavedGuard(
	isDirty: () => boolean,
	options: UnsavedGuardOptions = {}
): UnsavedGuardState {
	let open = $state(false);
	let pendingTarget = $state<string | null>(null);
	let pendingExternal = $state(false);
	let bypassTarget: string | null = null;

	const beforeNav = getNavExport<BeforeNavigateFn>('beforeNavigate');
	if (browser && beforeNav) {
		beforeNav((nav) => {
			const url = nav.to?.url;
			const external = !!url && typeof window !== 'undefined' && url.origin !== window.location.origin;
			// A path starting with // would be interpreted as a new host by goto.
			const target = url && !external && !url.pathname.startsWith('//')
				? `${url.pathname}${url.search}${url.hash}`
				: url?.href ?? null;
			if (bypassTarget && nav.type === 'goto' && !external && target === bypassTarget) {
				bypassTarget = null;
				return;
			}
			if (!isDirty()) return;

			nav.cancel();

			// Browser unload / external navigation triggers native leave prompt via cancel().
			if (nav.type === 'leave') return;

			pendingExternal = external;
			pendingTarget = target;
			open = true;
		});
	}

	if (browser) {
		onMount(() => {
			const onBeforeUnload = (e: BeforeUnloadEvent) => {
				if (!isDirty()) return;
				e.preventDefault();
				e.returnValue = '';
			};
			window.addEventListener('beforeunload', onBeforeUnload);
			return () => {
				window.removeEventListener('beforeunload', onBeforeUnload);
			};
		});
	}

	function stay(): void {
		open = false;
		pendingTarget = null;
		pendingExternal = false;
	}

	async function leave(): Promise<void> {
		const target = pendingTarget;
		const external = pendingExternal;
		open = false;
		pendingTarget = null;
		pendingExternal = false;

		if (!target) return;
		if (external && typeof window !== 'undefined') {
			window.location.href = target;
			return;
		}
		const gotoFn = getNavExport<GotoFn>('goto');
		if (gotoFn) {
			bypassTarget = target;
			try {
				await gotoFn(target);
			} finally {
				if (bypassTarget === target) bypassTarget = null;
			}
		}
	}

	return {
		get open() {
			return open;
		},
		get title() {
			return options.title ?? t('common.unsaved_title');
		},
		get message() {
			return options.message ?? t('common.unsaved_body');
		},
		get stayLabel() {
			return options.stayLabel ?? t('common.unsaved_stay');
		},
		get leaveLabel() {
			return options.leaveLabel ?? t('common.unsaved_leave');
		},
		stay,
		leave,
	};
}
