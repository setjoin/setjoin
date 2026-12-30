<svelte:options runes={true} />

<script lang="ts">
  import '../app.css';
  import { beforeNavigate, goto } from '$app/navigation';
  import { blockDialogShortcuts } from '$lib/actions/blockDialogShortcuts';
  import { parseOIDCOPContinuation } from '$lib/auth/oidcContinue';
  import {
    buildLoginHrefWithReturnTo,
    clearPendingLoginReturnTo,
    consumePendingLoginReturnToResult,
    parseLoginReturnTo,
  } from '$lib/auth/returnTo';
  import { page } from '$app/state';
  import { version as buildVersion } from '$app/environment';
  import { onMount, setContext, tick, untrack } from 'svelte';
  import { authenticated, user, authIdentity, logout, checkAuth, ensureInitialAuthProbe, authInitializing, authResolution, impersonating, adminConsoles } from '$lib/stores/auth';
  import { deviceBlock } from '$lib/stores/deviceBlock';
  import { touRemediation } from '$lib/stores/touRemediation';
  import { riskRemediation } from '$lib/stores/riskRemediation';
  import { typedFetch } from '$lib/http';
  import TermsAcceptance from '$lib/components/TermsAcceptance.svelte';
  import { effectiveCaps, firstEnabledApp, jmapSession, sessionResolved } from '$lib/stores/session';
  import { approvalsCount } from '$lib/stores/approvals.svelte';
  import { agentPendingStore } from '$lib/stores/agentPending.svelte';
  import { scheduleRailBadgeHydration } from '$lib/nav/railBadges';
  import type { ApprovalsResponse } from '$lib/types/approvals';
  import { chatStore } from '$lib/chat/store.svelte';
  import { composeStore, MAX_COMPOSE_SESSIONS } from '$lib/stores/compose';
  import {
    readValidDraftSnapshotForOwner,
    purgeDraftSnapshot,
    updateRemainingDraftSnapshot,
    type DraftRecoverySnapshot,
    type RecoveredDraft,
  } from '$lib/stores/draftRecovery';
  import { t, locale } from '$lib/i18n';
  import { homeLabelFor, pageTitle } from '$lib/nav/pageTitle';
  import { consoleForPath as adminConsoleForPath } from '$lib/admin/guard';
  import { Toast, Button, Dialog, Spinner } from '$lib/components/ui';
  import AppRail from '$lib/components/AppRail.svelte';
  import AppTopbar from '$lib/components/AppTopbar.svelte';
  import { loadRemindersWindow, loadRiskRemediation, loadShellOverlays } from '$lib/components/deferredViews';
  import DeviceNotApprovedBanner from '$lib/components/DeviceNotApprovedBanner.svelte';
  import ErrorFallback from '$lib/components/ErrorFallback.svelte';
  import RouteBoundaryTitle from '$lib/components/RouteBoundaryTitle.svelte';
  import { consumeRequest, requestTour, shouldAutoRequestTour, tourRequest } from '$lib/onboarding/request.svelte';
  import {
    TOUR_HOST_CONTEXT,
    type InboxReadiness,
    type TourHostContext,
  } from '$lib/onboarding/host';
  import { installWipeHandler, installCapsHandler } from '$lib/offline/wipe';
  import { registerOfflineMail } from '$lib/offline/boot';
  import { metadataOnlyHost } from '$lib/offline/metadataBridge';
  import { installMetadataSync } from '$lib/offline/metadataSync';
  import {
    captureMailOwner, captureMetadataMember, controlLogin, hasMailMember, mailLoginGeneration, mailTeardownPending,
    metadataAdmission, setPersonalIssueView
  } from '$lib/offline/personalSession';
  import { setPushSessionReady } from '$lib/jmap/websocket';
  import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';
  import { createAgentPendingSyncAdapter } from '$lib/sync/webmail/adapters/agentPending';
  import { installPushActionHandler } from '$lib/native/pushAction.svelte';
  import { installServiceWorkerGenerationCoordinator, type ServiceWorkerGenerationCoordinator } from '$lib/native/sw-coordinator';
  import { markProductInteractive, markProductReady } from '$lib/performance/marks';
  import { registerNativePush } from '$lib/push/subscribe';
  import type { AppId } from '$lib/types/jmap';
  import { GUEST_APPS, appForPath, type AdminConsoleId } from '$lib/nav/navConfig';
  import { applyTheme } from '$lib/theme/apply';
  import { showToast, TOAST_HOST_CONTEXT } from '$lib/components/ui';
  import { findMainLandmark, focusMainLandmark, focusRecoveredMain } from '$lib/utils/focusMain';

  let { children } = $props();

  // Shell state
  let quickCommandsOpen = $state(false);
  let tourRequestedFor = $state<string | null>(null);
  let inboxReadiness = $state<InboxReadiness>('inactive');
  setContext<TourHostContext>(TOUR_HOST_CONTEXT, {
    setInboxReadiness(readiness) {
      inboxReadiness = readiness;
    },
    setQuickCommandsOpen(open) {
      quickCommandsOpen = open;
    },
  });
  setContext(TOAST_HOST_CONTEXT, true);

  // Multi-compose (QoL #18): announce the auto-minimize swap politely. When a new
  // compose opens over one or more existing windows they are minimized to the dock;
  // focus is moved into the new window by ComposeScreen — this narrates that for AT.
  let composeAnnounce = $state('');
  let prevComposeCount = 0;
  $effect(() => {
    const n = $composeStore.sessions.length;
    if (n > prevComposeCount && prevComposeCount > 0) {
      composeAnnounce = t('compose.auto_minimized_announce');
    }
    prevComposeCount = n;
  });
  // One request owns the loading dialog and its eventual replacement.
  let overlay = $state<'drawer' | 'palette' | 'shortcuts' | null>(null);
  let overlayAttempt = $state(0);
  let remindersAttempt = $state(0);
  let riskAttempt = $state(0);
  let loggingOut = $state(false);
  // Keep the live region mounted when the authenticated shell disappears.
  let hadSession = $state(false);
  $effect(() => { if ($authenticated) hadSession = true; });
  const retiringMail = $derived.by(() => {
    void $mailLoginGeneration;
    return mailTeardownPending();
  });

  // Minimized windows still own live editors. Route changes (including Back)
  // must go through their normal save/discard flow before changing mailbox.
  beforeNavigate(({ to, cancel }) => {
    if (to?.url.pathname !== '/inbox' || !$composeStore.sessions.length) return;
    const target = to.url.searchParams.get('mbx') || null;
    const conflict = composeStore.collectSessionSnapshots().find(({ draft }) => draft.accountId !== target);
    if (!conflict) return;
    cancel();
    showToast(t('mail_scope.drafts'));
    composeStore.restore(conflict.id);
  });

  let recoverableDraftsSnapshot = $state<DraftRecoverySnapshot | null>(null);
	let swGenerationCoordinator: ServiceWorkerGenerationCoordinator | null = null;
  let theme = $state<'light' | 'dark'>('light');
  // Guest identity comes from authenticated server state, independently of
  // capability loading. This keeps the shell constrained while JMAP caps are
  // absent, in flight, or failed.
  let guestSession = $derived($user?.accountType === 'guest' || $jmapSession?.isGuest === true);
  let shellEnabledApps = $derived<AppId[]>(
    guestSession
      ? ($jmapSession?.effectiveCapabilities
          ? $effectiveCaps.enabledApps.filter((app) => GUEST_APPS.includes(app))
          : ['chat'])
      : $effectiveCaps.enabledApps
  );
  // Keep the exact in-app link while discovery runs. Never mount the Meet
  // child (which immediately reads the list or slug) without an entitlement.
  const guestMeetBlocked = $derived(
    guestSession && page.url.pathname === '/meet' && !shellEnabledApps.includes('meet')
  );

  // ToU remediation: pending ToU list fetched when http.ts signals remediation=="terms".
  interface PendingTou { id: number; name: string; version: number; body_md: string; require_scroll: boolean; }
  let touPendingList = $state<PendingTou[] | null>(null);
  let composeSurfaceOpen = $derived($composeStore.sessions.some((session) => !session.minimized));
	let swActivationSafe = $derived(
		$composeStore.sessions.length === 0 &&
		!page.url.pathname.startsWith('/meet') &&
		!page.url.pathname.startsWith('/drive')
	);
  const overlayBlocked = $derived(quickCommandsOpen || !!touPendingList?.length || $riskRemediation.pending);
  const tourHostBlocked = $derived(overlayBlocked || overlay !== null || composeSurfaceOpen);
  // Only explicit replay needs a loading/error dialog. The loaded tour
  // waits for the Inbox anchors without blocking its own resolution.
  const replayPending = $derived(
    !guestSession && tourRequest.pending && tourRequest.force && page.url.pathname.startsWith('/inbox')
  );
  const overlayRequested = $derived(!overlayBlocked && (overlay !== null || (replayPending && !composeSurfaceOpen)));

  function dismissOverlays() {
    overlay = null;
    if (replayPending) consumeRequest();
  }

  // Retire an interrupted modal before a late chunk can install a new
  // focus trap above a mandatory dialog or the quick command editor.
  $effect.pre(() => {
    if (overlayBlocked) overlay = null;
  });

  $effect(() => {
		swGenerationCoordinator?.setSafeToActivate(swActivationSafe);
	});

	$effect(() => {
    if (!$touRemediation.pending) {
      touPendingList = null;
      return;
    }
    void typedFetch<PendingTou[]>('/terms/pending', {
      loginRedirect: null,
      onError: () => 'Failed to load terms'
    }).then(list => {
      touPendingList = list;
    }).catch(() => { /* leave null — original blocked-request error is already surfaced */ });
  });

  // /auth/me also succeeds while terms or risk verification blocks JMAP.
  // Gate member push before the shell and its children subscribe. Guests
  // retain their independent transport and do not need a member session.
  $effect.pre(() => {
    setPushSessionReady($authenticated && (guestSession || $jmapSession !== null));
  });

  // Offline caps are authenticated user state. Installing this while logged
  // out made every public page issue a doomed bootstrap request and, before the
  // API namespace cut-over was fixed, allowed the SPA fallback's 200 HTML to
  // masquerade as a successful response. The effect follows session changes
  // and tears the listener down automatically on logout.
  const offlineMember = $derived(
    !metadataOnlyHost && $authenticated && $controlLogin !== null && !$impersonating && !guestSession &&
      $user?.accountType === 'member' && $user.hasMailbox
      ? `${$controlLogin}:${$user.userId}`
      : null
  );
  $effect.pre(() => {
    const delegated = page.url.pathname === '/inbox' && page.url.searchParams?.get('mbx') != null;
    setPersonalIssueView(!delegated);
  });
  // A metadata-only shell has no personal issue, attachment or manual controls.
  // Bind one listener per authenticated login, independent of UI session refresh.
  const cacheLogin = $derived(
    metadataOnlyHost && $authenticated && $authResolution.state === 'authenticated' &&
    $controlLogin !== null && $metadataAdmission !== null && !guestSession && captureMetadataMember()
      ? $metadataAdmission
      : null
  );
  $effect(() => {
    if (cacheLogin === null) return;
    return untrack(() => installMetadataSync(getWebmailSyncCoordinator('member')));
  });
  $effect(() => {
    if (!offlineMember || !hasMailMember()) return;
    return installCapsHandler();
  });

  $effect(() => {
    if (!offlineMember || !hasMailMember()) return;
    return registerOfflineMail(getWebmailSyncCoordinator('member'), $jmapSession);
  });

  // Wave 2.8 (#555): activate the singleton Webmail SyncCoordinator, install the
  // session-scoped `offline.wipe` control handler (reinstalled cleanly across SPA
  // logout → re-login), evict ANY cached inactive Chat channel on `scope_revoked`,
  // and apply device-targeted wipes.
  const syncLogin = $derived($authenticated ? $controlLogin : null);
  $effect(() => {
    if (syncLogin === null) return;
    const coord = getWebmailSyncCoordinator(guestSession ? 'guest' : 'member');
    const offRevoke = coord.onScopeRevoked((event) => {
      if (event.scopeKind !== 'channel') return;
      const cid = Number(event.scopeId);
      if (Number.isSafeInteger(cid) && cid > 0) {
        chatStore.revokeChannelScope(cid);
      }
    });
    const offWipe = guestSession
      ? null
      : installWipeHandler({
          logout: () => {
            // Fire auth logout (clears tokens/cookies) then navigate to the security-event
            // screen. Errors are ignored — we navigate regardless so the user is never
            // left in a limbo half-auth state.
            const sameOwner = captureMailOwner();
            void logout().finally(() => {
              if (sameOwner()) return goto('/security-event?reason=remote-wipe');
            });
          },
        });
    return () => {
      offWipe?.();
      offRevoke();
    };
  });

  // Live SyncCoordinator adapter for personal Agent pending-action wakeups.
  // Never mounted for guest sessions or when feature.agent_access is OFF.
  $effect(() => {
    if (!showAuthenticatedShell || publicRoute || guestSession || !$effectiveCaps.agentAccess) {
      agentPendingStore.reset();
      return;
    }
    const coord = getWebmailSyncCoordinator('member');
    const offAgentPending = coord.register(createAgentPendingSyncAdapter());
    return () => {
      offAgentPending();
    };
  });

  // Admin consoles — guard by isAdmin first (UX only; real enforcement is 403),
  // then derive from the session's admin.consoles (Go admin.ConsolesForPerms).
  let adminConsoleIds = $derived<AdminConsoleId[]>(
    $user?.isAdmin ? $adminConsoles : []
  );

  // Active app detection from current route. Admin ids are prefixed so a
  // console never collides with the capability app that shares its name.
  let activeApp = $derived.by((): string => {
    const p = page.url.pathname;
    const app = appForPath(p);
    if (app) return app;
    if (p === '/settings' || p.startsWith('/settings/')) return 'settings';
    if (p === '/admin' || p.startsWith('/admin/')) {
      const consoleId = adminConsoleForPath(p);
      if (consoleId && adminConsoleIds.includes(consoleId)) {
        return `admin:${consoleId}`;
      }
      return 'admin';
    }
    if (p === '/apps' || p.startsWith('/apps/')) return 'view:apps';
    if (p === '/directory' || p.startsWith('/directory/')) return 'view:directory';
    if (p === '/agent/confirm' || p.startsWith('/agent/confirm/')) return 'view:agent_confirm';
    if (p === '/agent/oauth/authorize' || p.startsWith('/agent/oauth/authorize/')) return 'view:agent_oauth';
    return 'view:unknown';
  });
  let publicRoute = $derived(
    page.url.pathname === '/' ||
    page.url.pathname === '/setup' ||
    page.url.pathname.startsWith('/security-event') ||
    page.url.pathname.startsWith('/guest-invite/') ||
    page.url.pathname.startsWith('/book') ||
    page.url.pathname.startsWith('/meet/join')
  );

  function currentUrlForReturnTo(): string {
    const rawSearch = (page.url as { search?: unknown }).search;
    const search =
      typeof rawSearch === 'string'
        ? rawSearch
        : page.url.searchParams?.toString()
          ? `?${page.url.searchParams.toString()}`
          : '';
    const hash = page.url.hash ?? '';
    return `${page.url.pathname}${search}${hash}`;
  }

  // Public booking is a standalone unauthenticated app. Start the one auth
  // bootstrap only when this persistent layout first enters a protected route.
  $effect(() => {
    if (!publicRoute) ensureInitialAuthProbe();
  });

  // Product marks describe useful states for the real-gateway performance
  // rail. Public content is intentionally independent of the auth probe;
  // protected shell visibility still requires authenticated resolution.
  $effect(() => {
    if (publicRoute) {
      markProductReady('public-visible');
      return markProductInteractive('public-interactive');
    }
    if ($authenticated && !$authInitializing) markProductReady('shell-visible');
  });

  // Lazily hydrate Approvals, Chat, and Agent pending rail badges after shell interactive/idle.
  let badgeHydrationIdentity: string | null = null;
  let badgeHydratedApprovals = false;
  let badgeHydratedChat = false;
  let badgeHydratedAgentPending = false;

  $effect(() => {
    const activeIdentity =
      showAuthenticatedShell && !publicRoute && ($sessionResolved || $jmapSession !== null) && $user
        ? authIdentity($user)
        : null;
    if (!activeIdentity) {
      badgeHydrationIdentity = null;
      badgeHydratedApprovals = false;
      badgeHydratedChat = false;
      badgeHydratedAgentPending = false;
      return;
    }
    if (badgeHydrationIdentity !== activeIdentity) {
      badgeHydrationIdentity = activeIdentity;
      badgeHydratedApprovals = false;
      badgeHydratedChat = false;
      badgeHydratedAgentPending = false;
    }
    if (!$effectiveCaps.agentAccess) {
      badgeHydratedAgentPending = false;
    }
    const wantApprovals = !guestSession && !$impersonating && shellEnabledApps.includes('approvals') && !badgeHydratedApprovals;
    const wantChat = shellEnabledApps.includes('chat') && !badgeHydratedChat;
    const wantAgentPending = !guestSession && $effectiveCaps.agentAccess && !badgeHydratedAgentPending;
    if (!wantApprovals && !wantChat && !wantAgentPending) return;

    const approvalGen = approvalsCount.generation;
    const approvalPublication = approvalsCount.publication;
    const userEmail = $user?.email ?? '';
    const userId = $user?.userId;
    return scheduleRailBadgeHydration({
      approvalsEnabled: wantApprovals,
      chatEnabled: wantChat,
      agentPendingEnabled: wantAgentPending,
      guestSession,
      userEmail,
      userId,
      fetchApprovals: (signal) =>
        typedFetch<ApprovalsResponse>('/api/me/approvals', {
          signal,
          loginRedirect: null,
          stillCurrent: () => approvalGen === approvalsCount.generation &&
            approvalPublication === approvalsCount.publication && !guestSession && !$impersonating &&
            $authenticated && shellEnabledApps.includes('approvals'),
        }),
      fetchChat: (signal) => chatStore.loadConversations({ signal, loginRedirect: null }),
      fetchAgentPending: (signal) => agentPendingStore.refresh({ signal }),
      onApprovalsStarted: () => {
        badgeHydratedApprovals = true;
      },
      onChatStarted: () => {
        badgeHydratedChat = true;
      },
      onAgentPendingStarted: () => {
        badgeHydratedAgentPending = true;
      },
      onApprovalsCount: (count) => {
        approvalsCount.setForGenerationIfUnchanged(approvalGen, approvalPublication, count);
      },
    });
  });

  // Auth guard
  $effect(() => {
    if (!$authInitializing && !$authenticated && $authResolution.state === 'anonymous') {
      const p = page.url.pathname;
      // '/' is the login page itself; /setup, /security-event, and
      // /guest-invite/* are the
      // other public landing pages — none should redirect. Redirecting '/' → '/'
      // re-fires this effect on every navigation, an infinite loop that pegs the
      // main thread so the login form never renders (a logged-out / post-logout
      // user is locked out). Excluding '/' breaks the loop. /book/* (feature #6)
      // is the FIRST unauthenticated PUBLIC app surface — a stranger with no
      // session must be able to land on a booking page/confirm link without
      // ever bouncing through login. /meet/join/* (Meet B1 Task 17) is the
      // second: the guest lobby page — an authenticated visitor who lands
      // there is redirected into the app by the page itself (/meet?slug=…),
      // not by this guard.
      if (p !== '/' && p !== '/setup' && !p.startsWith('/security-event') && !p.startsWith('/guest-invite/') && !p.startsWith('/book') && !p.startsWith('/meet/join')) {
        const loginHref = buildLoginHrefWithReturnTo(currentUrlForReturnTo());
        if (loginHref !== '/') goto(loginHref, { replaceState: true });
        else {
          // A rejected or oversized agent task cannot be resumed after sign-in;
          // send the user to the login notice so they know to reopen the
          // original link instead of silently losing the task.
          const agentTaskRoute =
            p.startsWith('/agent/confirm') || p.startsWith('/agent/oauth/authorize');
          goto(agentTaskRoute ? '/?returnInvalid=1' : '/');
        }
      }
    }
  });

  // Deduplicate URL-driven invalid-return toasts so session resolution flipping
  // from false->true while still on '/' does not emit the warning twice.
  let lastInvalidReturnToastUrl = '';

  // Post-login redirect to first enabled app
  $effect(() => {
    if ($authenticated && page.url.pathname === '/') {
      const continueRaw = page.url.searchParams?.get('continue') ?? null;
      const returnToRaw = page.url.searchParams?.get('returnTo') ?? null;
      const returnInvalid = page.url.searchParams?.get('returnInvalid') === '1';
      const oidcContinuation = parseOIDCOPContinuation(continueRaw);
      const returnTo = parseLoginReturnTo(returnToRaw);
      if (oidcContinuation) {
        lastInvalidReturnToastUrl = '';
        clearPendingLoginReturnTo();
        window.location.assign(oidcContinuation);
      } else if (returnTo) {
        lastInvalidReturnToastUrl = '';
        clearPendingLoginReturnTo();
        goto(returnTo, { replaceState: true });
      } else if (continueRaw !== null || returnToRaw !== null || returnInvalid || guestSession) {
        // An explicit (even rejected) route target, returnInvalid=1, or a guest
        // session outranks any task remembered for a previous SSO round-trip.
        clearPendingLoginReturnTo();
        if (returnInvalid || (returnToRaw !== null && !returnTo)) {
          const urlKey = `${page.url.pathname}?${page.url.searchParams?.toString() ?? ''}`;
          if (lastInvalidReturnToastUrl !== urlKey) {
            lastInvalidReturnToastUrl = urlKey;
            untrack(() => showToast(t('login.return_to_invalid'), { variant: 'danger' }));
          }
        }
        if ($sessionResolved || $jmapSession !== null) {
          goto($firstEnabledApp, { replaceState: true });
        }
      } else {
        lastInvalidReturnToastUrl = '';
        const pending = consumePendingLoginReturnToResult();
        if (pending.status === 'ok') {
          goto(pending.returnTo, { replaceState: true });
        } else {
          if (pending.status === 'invalid') {
            untrack(() => showToast(t('login.return_to_invalid'), { variant: 'danger' }));
          }
          if ($sessionResolved || $jmapSession !== null) {
            goto($firstEnabledApp, { replaceState: true });
          }
        }
      }
    } else {
      lastInvalidReturnToastUrl = '';
    }
  });

  // Consume a validated agent task remembered before an external SSO round-trip.
  // OIDC's server callback lands on /apps by default and SAML on `/` (handled
  // above). Only those default landing routes may consume the remembered task;
  // an explicit agent-task deep link or any other route clears the stale target
  // instead of being hijacked by an abandoned SSO attempt.
  $effect(() => {
    if (!$authenticated || $authInitializing) return;
    const p = page.url.pathname;
    if (p === '/') return;
    const params = page.url.searchParams;
    const hasExplicitTarget =
      params?.has('continue') ||
      params?.has('returnTo') ||
      (params?.size ?? 0) > 0 ||
      Boolean(page.url.hash);
    const agentTaskRoute =
      p.startsWith('/agent/confirm') || p.startsWith('/agent/oauth/authorize');
    const defaultSsoLandingRoute =
      p === '/apps' || p === '/inbox' || p === '/chat' || p === $firstEnabledApp;
    if (
      guestSession ||
      p.startsWith('/blocked') ||
      p.startsWith('/security-event') ||
      hasExplicitTarget ||
      agentTaskRoute ||
      !defaultSsoLandingRoute
    ) {
      clearPendingLoginReturnTo();
      return;
    }
    const pending = consumePendingLoginReturnToResult();
    if (pending.status === 'ok') {
      if (currentUrlForReturnTo() !== pending.returnTo) {
        goto(pending.returnTo, { replaceState: true });
      }
    } else if (pending.status === 'invalid') {
      untrack(() => showToast(t('login.return_to_invalid'), { variant: 'danger' }));
    }
  });

  // First-run welcome tour: request once per email on inbox landing.
  // WelcomeTour itself decides whether to show (checks the per-user seen flag).
  $effect(() => {
    const email = $user?.email;
    if (
      shouldAutoRequestTour({
        authInitializing: $authInitializing,
        authenticated: $authenticated,
        pathname: page.url.pathname,
        email,
        alreadyRequested: tourRequestedFor === email,
      }) && !guestSession
    ) {
      tourRequestedFor = email ?? null;
      requestTour(false);
    }
  });

  // CA-2 device lockdown: navigate to /blocked when jmapCall receives 403 BZ095.
  $effect(() => {
    if ($deviceBlock.blocked) {
      const ref = $deviceBlock.ref;
      const url = '/blocked' + (ref ? '?ref=' + encodeURIComponent(ref) : '');
      goto(url);
    }
  });

  // Route guard for blocked apps (strict fail-closed entitlements).
  // Guests (G3, preserving P11c/codex C-6): a ROUTE ALLOWLIST — only
  // entitlement-backed Chat and Meet. Never the member prefix map below (it
  // omits /approvals /apps /settings /admin — deny-list rot, not meant to
  // fail closed for a guest) and never $firstEnabledApp when caps are absent.
  // Deny-by-default: fails CLOSED whether or not server caps ever arrive.
  // (/blocked is NOT added to this allowlist: deviceBlock is set only by
  // jmap/client.ts's jmapCall 403 BZ095 path, which chat's own chatFetch never
  // calls in G2 — a guest session cannot reach it.)
  // Members: enforce once capabilities arrive or session loading resolves.
  $effect(() => {
    if (!$authenticated || $authInitializing) return;
    const p = page.url.pathname;
    if ($user?.accountType === 'guest') {
      if (guestMeetBlocked && !$sessionResolved && !$jmapSession?.effectiveCapabilities) return;
      const app = appForPath(p);
      if (!app || !shellEnabledApps.includes(app)) {
        const fallback = shellEnabledApps.includes('chat') ? '/chat'
          : shellEnabledApps.includes('meet') ? '/meet'
          : '/apps';
        if (p !== fallback) goto(fallback, { replaceState: true });
      }
      return;
    }
    if (!$sessionResolved && !$jmapSession?.effectiveCapabilities) return;
    const app = appForPath(p);
    if (app && !$effectiveCaps.enabledApps.includes(app)) {
      goto($firstEnabledApp, { replaceState: true });
    }
  });

  // Theme
  onMount(() => {
    const syncTheme = () => {
      theme = document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
    };
    syncTheme();
    const themeObserver = new MutationObserver(syncTheme);
    themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    window.addEventListener('sj-theme-change', syncTheme);

    function isTypingTarget(el: HTMLElement | null): boolean {
      if (!el) return false;
      const tag = el.tagName;
      const contentEditableAttr = el.getAttribute?.('contenteditable');
      const editable =
        el.isContentEditable ||
        contentEditableAttr === '' ||
        contentEditableAttr === 'true' ||
        contentEditableAttr === 'plaintext-only' ||
        Boolean(el.closest?.('[contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"]'));
      return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || editable;
    }

    // Cmd+K / Ctrl+K & ? keyboard shortcuts
    function onKeydown(e: KeyboardEvent) {
      if (!showAuthenticatedShell || overlayBlocked || e.defaultPrevented || e.isComposing || e.keyCode === 229 || e.repeat) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        if (overlay === 'palette' || !isTypingTarget(e.target as HTMLElement | null)) {
          e.preventDefault();
          overlay = overlay === 'palette' ? null : 'palette';
        }
        return;
      }
      if (e.key === '?' && !e.ctrlKey && !e.metaKey && !e.altKey) {
        if (
          (overlay === null || overlay === 'shortcuts') &&
          !isTypingTarget(e.target as HTMLElement | null) &&
          !isTypingTarget(document.activeElement as HTMLElement | null)
        ) {
          e.preventDefault();
          overlay = overlay === 'shortcuts' ? null : 'shortcuts';
        }
      }
    }
    document.addEventListener('keydown', onKeydown);

    // Native-shell push action bridge (QoL #9): window.__setjoinPushAction.
    const offPushAction = installPushActionHandler();
    // Native-shell push-MFA registration: capture the OS push token + device
    // ECDH key and register them with the server. No-op on web / shells without
    // `push`; never prompts. Fire-and-forget — a failure must not block boot.
    void registerNativePush().catch(() => {});
		swGenerationCoordinator = installServiceWorkerGenerationCoordinator(buildVersion, swActivationSafe);

    return () => {
      themeObserver.disconnect();
      window.removeEventListener('sj-theme-change', syncTheme);
      document.removeEventListener('keydown', onKeydown);
      offPushAction();
			swGenerationCoordinator?.dispose();
			swGenerationCoordinator = null;
    };
  });

  function toggleTheme() {
    const next = theme === 'light' ? 'dark' : 'light';
    theme = next;
    applyTheme(next);
  }

  async function doLogout() {
    if (loggingOut) return;
    loggingOut = true;
    const sameOwner = captureMailOwner();
    try {
      await logout();
      if (sameOwner()) goto('/');
    } catch {
      if (sameOwner()) showToast(t('apps.logout_error'), { variant: 'danger' });
    } finally {
      loggingOut = false;
    }
  }

  function onTouAllAccepted() {
    touRemediation.set({ pending: false });
    location.reload(); // re-issue the blocked request with satisfied gate
  }

  function onRiskVerified() {
    riskRemediation.set({ pending: false });
    location.reload(); // re-issue the blocked request with refreshed auth
  }

  const tabTitle = $derived.by(() => {
    void $locale;
    return pageTitle(page.url.pathname, page.error ? page.status : 0);
  });

  // The booking receipt owns its changing confirmation/cancellation title while
  // rendered. A component boundary failure replaces the receipt without setting
  // page.error, so the failed snippet re-emits the route title in that case.
  const routeOwnsDocumentTitle = $derived(
    !page.error && /^\/book\/confirm\/?$/.test(page.url.pathname)
  );

  const recoveryPath = $derived(
    guestSession
      ? (shellEnabledApps.includes('chat') ? '/chat' : shellEnabledApps.includes('meet') ? '/meet' : '/apps')
      : $firstEnabledApp
  );

  const recoveryLabel = $derived.by(() => {
    void $locale;
    return homeLabelFor(recoveryPath);
  });

  const publicRecoveryHref = $derived($authenticated ? recoveryPath : '/');
  const publicRecoveryLabel = $derived.by(() => {
    void $locale;
    return $authenticated ? recoveryLabel : t('errors.back_to_sign_in');
  });

  function appTitle(): string {
    void $locale;
    if (activeApp === 'mail')      return t('app.mail') || 'Mail';
    if (activeApp === 'calendar')  return t('app.calendar') || 'Calendar';
    if (activeApp === 'contacts')  return t('app.contacts') || 'Contacts';
    if (activeApp === 'notes')     return t('app.notes');
    if (activeApp === 'tasks')     return t('app.tasks') || 'Tasks';
    if (activeApp === 'approvals') return t('app.approvals') || 'Approvals';
    if (activeApp === 'chat')      return t('app.chat') || 'Chat';
    if (activeApp === 'meet')      return t('app.meet') || 'Meet';
    if (activeApp === 'drive')     return t('app.drive') || 'Drive';
    if (activeApp === 'settings')  return t('app.settings') || 'Settings';
    if (activeApp === 'admin' || activeApp.startsWith('admin:')) {
      return t('app.admin') || 'Admin';
    }
    if (activeApp === 'view:apps') return t('shell.view_apps');
    if (activeApp === 'view:directory') return t('shell.view_directory');
    if (activeApp === 'view:agent_confirm') return t('shell.view_agent_confirm');
    if (activeApp === 'view:agent_oauth') return t('shell.view_agent_oauth');
    return t('shell.view_unknown');
  }

  function focusMainContent(e: Event) {
    e.preventDefault();
    const main = document.getElementById('main-content');
    (main?.querySelector<HTMLElement>('.admin-content') ?? main)?.focus();
  }

  // Boundary retry re-renders route content in place, removing the focused Retry
  // button. Move focus to the replacement main landmark, or to the first visible
  // heading for the public boundary, matching the +error.svelte retry handoff.
  async function retryBoundary(reset: () => void) {
    reset();
    await tick();
    if (typeof document === 'undefined') return;
    const host = document.querySelector<HTMLElement>('.sj-unauthenticated-content');
    if (!host) {
      focusRecoveredMain(document);
      return;
    }
    const main = findMainLandmark(host);
    const heading = Array.from(host.querySelectorAll<HTMLElement>('h1, h2, h3, h4, h5, h6')).find(
      (el) => !el.closest('[hidden], [aria-hidden="true"]')
    );
    focusMainLandmark(main ?? heading ?? host);
  }

  async function retryAuthCheck() {
    await checkAuth();
    await tick();
    if (typeof document === 'undefined' || $authResolution.state === 'unavailable') return;
    focusRecoveredMain(document);
  }

  const isOwnedPublicMainRoute = $derived(/^\/(?:blocked|security-event)\/?$/.test(page.url.pathname));
  const pageOwnsPublicMain = $derived(isOwnedPublicMainRoute && !page.error);

  let showAuthenticatedShell = $derived(
    !($authInitializing && !publicRoute) &&
    $authenticated &&
    !isOwnedPublicMainRoute
  );

  // Retain intent across member navigation, never across shell lifetimes.
  const shellOwner = $derived(showAuthenticatedShell && $user ? authIdentity($user) : null);
  $effect.pre(() => {
    void shellOwner;
    void guestSession;
    return () => {
      overlay = null;
      tourRequestedFor = null;
      consumeRequest();
    };
  });

  // A5 (#697): validate and surface 401 draft recovery snapshot only inside the
  // authenticated non-guest, non-impersonating shell; purge immediately on
  // guest session, owner mismatch, expired TTL, or malformed JSON.
  $effect(() => {
    if ($authInitializing) return;
    const inAuthedShell = $authenticated && !isOwnedPublicMainRoute;
    if (!inAuthedShell) {
      recoverableDraftsSnapshot = null;
      return;
    }
    const currentUser = $user;
    if (!currentUser || guestSession || $impersonating) {
      if (guestSession || $impersonating) {
        purgeDraftSnapshot();
      }
      recoverableDraftsSnapshot = null;
      return;
    }
    if (!currentUser.hasMailbox) {
      recoverableDraftsSnapshot = null;
      return;
    }
    recoverableDraftsSnapshot = readValidDraftSnapshotForOwner(authIdentity(currentUser));
  });

  function restoreRecoveredDrafts() {
    if (!recoverableDraftsSnapshot) return;
    const remaining: RecoveredDraft[] = [];
    for (let i = 0; i < recoverableDraftsSnapshot.drafts.length; i++) {
      const draft = recoverableDraftsSnapshot.drafts[i];
      const openedId = composeStore.open({
        ...draft,
        restored: true,
        isRecoveredSnapshot: true,
      });
      if (openedId === null) {
        remaining.push(...recoverableDraftsSnapshot.drafts.slice(i));
        break;
      }
    }
    if (remaining.length === 0) {
      purgeDraftSnapshot();
      recoverableDraftsSnapshot = null;
    } else {
      recoverableDraftsSnapshot = updateRemainingDraftSnapshot(recoverableDraftsSnapshot, remaining);
      showToast(
        t('compose.recovery_slots_full', {
          max: String(MAX_COMPOSE_SESSIONS),
          count: String(remaining.length),
        }),
        { durationMs: 6000 }
      );
    }
  }

  function dismissRecoveredDrafts() {
    purgeDraftSnapshot();
    recoverableDraftsSnapshot = null;
  }
</script>

<svelte:head>
  <!-- The booking receipt owns its changing confirmation and cancellation title. -->
  {#if !routeOwnsDocumentTitle}
    <title>{tabTitle}</title>
  {/if}
</svelte:head>

<div class="sj-layout-root" class:sj-layout-root--shell={showAuthenticatedShell}>
<div class="sr-only" role="status" aria-live="polite" aria-atomic="true">
  {hadSession && !$authenticated ? t('mail_scope.signed_out') : ''}
</div>
{#if $authInitializing && !publicRoute}
  <main class="sj-shell-loading" aria-busy="true" aria-label={tabTitle}>
    <h1 class="sr-only">{tabTitle}</h1>
    <Spinner size={28} label={t('common.loading')} />
  </main>
{:else if $authenticated && !isOwnedPublicMainRoute}
  <a class="sj-skip-link" href="#main-content" onclick={focusMainContent}>
    {t('layout.skip_to_content')}
  </a>

  {#if $impersonating}
    <div class="sj-impersonation-banner" role="alert">
      <span>{t('shell.impersonation_banner', { email: $user?.email ?? '' })}</span>
      <button class="sj-impersonation-exit" onclick={async () => {
        const sameOwner = captureMailOwner();
        await logout();
        if (sameOwner()) { impersonating.set(false); goto('/'); }
      }}>
        {t('shell.impersonation_exit')}
      </button>
    </div>
  {/if}

  <!-- CA-2 report-only: show when admin enabled device_lockdown but web browser has no proof -->
  <DeviceNotApprovedBanner lockedDown={$effectiveCaps.deviceLockdown} approved={false} />

  <div class="sj-shell">
    <AppRail
      enabledApps={shellEnabledApps}
      activeApp={activeApp}
      adminConsoles={adminConsoleIds}
      theme={theme}
      userName={$user?.email ?? ''}
      userEmail={$user?.email ?? ''}
      appBadges={{ approvals: approvalsCount.count, chat: chatStore.railBadge.count }}
      settingsBadge={!guestSession && $effectiveCaps.agentAccess ? agentPendingStore.pendingCount : 0}
      guest={guestSession}
      onNavigate={(path) => goto(path)}
      onToggleTheme={toggleTheme}
      onSignOut={doLogout}
    />

    <div class="sj-shell-content">
      <!-- Per-app topbar; each route may provide its own via context/slot in M3+ -->
      <AppTopbar
        title={appTitle()}
        showBurger={true}
        onBurger={() => { if (!overlayBlocked) overlay = 'drawer'; }}
        onCommandPalette={() => { if (!overlayBlocked) overlay = 'palette'; }}
      />

      {#if recoverableDraftsSnapshot && !retiringMail && !guestSession && !$impersonating}
        <div class="sj-draft-recovery-banner" role="status" aria-live="polite" data-testid="draft-recovery-banner">
          <span class="sj-draft-recovery-banner__text">
            {t('compose.recovery_banner', { count: String(recoverableDraftsSnapshot.drafts.length) })}
          </span>
          <div class="sj-draft-recovery-banner__actions">
            <Button size="sm" variant="primary" onclick={restoreRecoveredDrafts}>
              {t('compose.recovery_restore')}
            </Button>
            <Button size="sm" variant="ghost" onclick={dismissRecoveredDrafts}>
              {t('compose.recovery_dismiss')}
            </Button>
          </div>
        </div>
      {/if}

      <!-- Primary app content. (UX #19: this used to be pane A of an outer
           SplitPane whose pane B mounted SideDock — a keep-alive split-view
           slot with no producer anywhere in the app ever passed it content
           and no UI ever called openDock(), so on any desktop-width viewport
           it rendered as a permanent ~40%-width empty panel with a live
           app-switcher select going nowhere. Removed: SideDock.svelte, its
           mount, and the dead dockOpen/dockApp/openDock/handleDockCollapse
           state — a real, wire-or-remove call, not a cosmetic one. See
           webmail/AGENTS.md's App shell section.) -->
      <div class="sj-shell-body">
        <div class="sj-primary-pane">
          <!-- Multi-compose (QoL #18): one ComposeScreen per open session, keyed
               by id so each keeps its own live editor + in-flight uploads. Only
               the maximized one is visible; minimized ones are CSS-hidden. -->
          {#if !guestSession && $composeStore.sessions.length > 0}
            {#await import('$lib/components/ComposeScreen.svelte') then Mod}
              {#each $composeStore.sessions as composeSession (composeSession.id)}
                <svelte:boundary>
                  <Mod.default session={composeSession} />
                  {#snippet failed(error, reset)}
                    <div
                      class="sj-compose-error-overlay"
                      class:sj-compose-error-overlay--minimized={composeSession.minimized}
                      role="dialog"
                      aria-modal="true"
                      aria-label={t('errors.compose.title')}
                    >
                      <ErrorFallback
                        {error}
                        onRetry={reset}
                        onDismiss={() => composeStore.close(composeSession.id)}
                        title={t('errors.compose.title')}
                        description={t('errors.compose.body')}
                      />
                    </div>
                  {/snippet}
                </svelte:boundary>
              {/each}
            {/await}
          {/if}
          <main class="sj-main-content" id="main-content" tabindex="-1">
            <svelte:boundary>
              {#if guestMeetBlocked || (retiringMail && page.url.pathname === '/inbox')}
                <p role="status">{t('common.loading')}</p>
              {:else}
                {#key page.url.pathname === '/inbox' ? $mailLoginGeneration : null}
                  {@render children?.()}
                {/key}
              {/if}
              {#snippet failed(error, reset)}
                {#if routeOwnsDocumentTitle}
                  <RouteBoundaryTitle title={tabTitle} />
                {/if}
                <ErrorFallback
                  {error}
                  onRetry={() => void retryBoundary(reset)}
                  showInboxLink={true}
                  headingLevel={1}
                  inboxHref={recoveryPath}
                  inboxLabel={recoveryLabel}
                  surface={activeApp === 'admin' || activeApp.startsWith('admin:') ? 'admin' : 'user'}
                />
              {/snippet}
            </svelte:boundary>
          </main>
        </div>
      </div>
    </div>
  </div>

  <!-- Start loading with the authenticated shell. Its rail, topbar and route
       paint independently. Keep first-use focus and Escape in the shared trap. -->
  {#key overlayAttempt}
    {#await loadShellOverlays()}
      <Dialog open={overlayRequested} title={t('common.loading')} onClose={dismissOverlays}>
        <div use:blockDialogShortcuts={true}>
          <Spinner size={20} label={t('common.loading')} />
        </div>
      </Dialog>
    {:then Overlays}
      <Overlays.GlobalDrawer
        open={overlay === 'drawer'}
        enabledApps={shellEnabledApps}
        appBadges={{ approvals: approvalsCount.count, chat: chatStore.railBadge.count }}
        activeApp={activeApp}
        adminConsoles={adminConsoleIds}
        theme={theme}
        userName={$user?.email ?? ''}
        userEmail={$user?.email ?? ''}
        settingsBadge={!guestSession && $effectiveCaps.agentAccess ? agentPendingStore.pendingCount : 0}
        guest={guestSession}
        onNavigate={(path) => goto(path)}
        onToggleTheme={toggleTheme}
        onSignOut={doLogout}
        onClose={() => (overlay = null)}
      />
      <Overlays.CommandPalette
        open={overlay === 'palette'}
        guest={guestSession}
        enabledApps={shellEnabledApps}
        adminConsoles={adminConsoleIds}
        onclose={() => { if (overlay === 'palette') overlay = null; }}
        onShowShortcuts={() => (overlay = 'shortcuts')}
      />
      <Overlays.KeyboardShortcutsDialog
        open={overlay === 'shortcuts'}
        guest={guestSession}
        enabledApps={shellEnabledApps}
        onclose={() => (overlay = null)}
      />
      {#if !guestSession}
        {#key shellOwner}
          <Overlays.WelcomeTour
            userEmail={$user?.email ?? ''}
            pathname={page.url.pathname}
            hostBlocked={tourHostBlocked}
            escapeAllowed={!tourHostBlocked}
            inboxReadiness={inboxReadiness}
          />
        {/key}
      {/if}
    {:catch}
      <Dialog open={overlayRequested} title={t('errors.boundary.title')} onClose={dismissOverlays}>
        <div use:blockDialogShortcuts={true}>
          <Button onclick={() => overlayAttempt++}>{t('common.retry')}</Button>
        </div>
      </Dialog>
    {/await}
  {/key}

  <!-- Multi-compose (QoL #18): minimized-compose dock + a polite live region that
       announces the auto-minimize swap when a new compose opens over existing ones. -->
  {#if !guestSession && $composeStore.sessions.some((s) => s.minimized)}
    {#await import('$lib/components/ComposeDock.svelte') then Mod}
      <Mod.default />
    {/await}
  {/if}
  <div aria-live="polite" aria-atomic="true" class="sr-only">{composeAnnounce}</div>

  {#if !guestSession}
    <!-- Reminder toasts (event VALARM / task reminder_at / flagged mail) — A6 surface. -->
    {#if !retiringMail}
      {#key $mailLoginGeneration}
        {#key remindersAttempt}
          {#await loadRemindersWindow() then Reminders}
            <Reminders.default />
          {:catch}
            <section class="sj-reminders-error" aria-label={t('reminders.title')}>
              <p role="alert">{t('reminders.title')} — {t('errors.boundary.title')}</p>
              <Button onclick={() => remindersAttempt++}>{t('common.retry')}</Button>
            </section>
          {/await}
        {/key}
      {/key}
    {/if}
  {/if}

  {#if touPendingList !== null && touPendingList.length > 0}
    <TermsAcceptance pending={touPendingList} onAllAccepted={onTouAllAccepted} />
  {/if}

  {#if $riskRemediation.pending}
    <!-- Keep verification mandatory while its module loads or needs a retry. -->
    {#key riskAttempt}
      {#await loadRiskRemediation()}
        <Dialog open title={t('risk_rem.loading')}>
          <div use:blockDialogShortcuts>
            <Spinner size={20} label={t('common.loading')} />
          </div>
        </Dialog>
      {:then Risk}
        <Risk.default
          signals={$riskRemediation.signals}
          correlationId={$riskRemediation.correlationId}
          onVerified={onRiskVerified}
        />
      {:catch}
        <Dialog open title={t('errors.boundary.title')}>
          <div use:blockDialogShortcuts>
            <Button onclick={() => riskAttempt++}>{t('common.retry')}</Button>
          </div>
        </Dialog>
      {/await}
    {/key}
  {/if}
{:else if $authResolution.state === 'unavailable' && !publicRoute}
  <main class="sj-auth-unavailable" tabindex="-1" aria-live="assertive">
    <h1>{t('auth.unavailable.title')}</h1>
    <p>{t('auth.unavailable.body')}</p>
    <button type="button" onclick={() => void retryAuthCheck()}>{t('common.retry')}</button>
  </main>
{:else}
  <!-- Public landing pages render without the mail shell. -->
  <svelte:element this={pageOwnsPublicMain ? 'div' : 'main'}
    class="sj-unauthenticated-content" tabindex="-1">
    <svelte:boundary>
      {@render children?.()}
      {#snippet failed(error, reset)}
        {#if routeOwnsDocumentTitle}
          <RouteBoundaryTitle title={tabTitle} />
        {/if}
        <svelte:element
          this={pageOwnsPublicMain ? 'main' : 'div'}
          tabindex={pageOwnsPublicMain ? -1 : undefined}
        >
          <ErrorFallback
            {error}
            onRetry={() => void retryBoundary(reset)}
            showInboxLink={true}
            headingLevel={1}
            inboxHref={publicRecoveryHref}
            inboxLabel={publicRecoveryLabel}
          />
        </svelte:element>
      {/snippet}
    </svelte:boundary>
  </svelte:element>
{/if}

  <!-- Root Toast stack serves both authenticated shell and public routes -->
  <Toast host />
</div>

<style>
  .sj-layout-root {
    height: 100%;
  }

  @media (min-width: 768px) {
    .sj-layout-root--shell {
      --sj-toast-left-inset: calc(56px + var(--space-4));
    }
  }
  .sj-shell-loading {
    position: fixed;
    inset: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    background: var(--surface-page);
  }

  .sj-auth-unavailable {
    min-height: 100dvh;
    display: grid;
    place-content: center;
    gap: var(--space-3);
    padding: var(--space-6);
    text-align: center;
    background: var(--surface-page);
    color: var(--text-primary);
  }

  .sj-auth-unavailable h1 { font-size: var(--text-xl); }
  .sj-auth-unavailable p { max-width: 42ch; color: var(--text-secondary); }
  .sj-auth-unavailable button {
    justify-self: center;
    min-height: 40px;
    padding: 0 var(--space-4);
    border: 1px solid var(--accent);
    border-radius: var(--radius-sm);
    background: var(--accent);
    color: var(--text-inverse);
    font: inherit;
    cursor: pointer;
  }

  .sj-skip-link {
    position: absolute;
    left: -9999px;
    top: 0;
    width: 1px;
    height: 1px;
    overflow: hidden;
    z-index: 1200;
  }

  .sj-skip-link:visited {
    color: var(--text-primary);
  }

  .sj-skip-link:focus,
  .sj-skip-link:focus-visible {
    position: fixed;
    left: var(--space-3);
    top: var(--space-3);
    width: auto;
    height: auto;
    overflow: visible;
    padding: var(--space-2) var(--space-3);
    background: var(--surface-card);
    color: var(--text-primary);
    border: 1px solid var(--border-accent);
    border-radius: var(--radius-sm);
    box-shadow: var(--focus-ring);
    font-size: var(--text-sm);
    font-weight: 600;
    text-decoration: none;
    outline: none;
  }

  .sj-impersonation-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 6px 16px;
    background: var(--warning-bg);
    border-bottom: 1px solid var(--warning-solid);
    font-size: var(--text-sm);
    color: var(--warning-fg);
    position: sticky;
    top: 0;
    z-index: 200;
  }

  .sj-impersonation-exit {
    padding: 2px 10px;
    border: 1px solid var(--warning-solid);
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--warning-fg);
    cursor: pointer;
    font-size: var(--text-sm);
  }

  .sj-impersonation-exit:hover {
    background: var(--warning-solid);
    color: var(--warning-fg-on-solid);
  }

  .sj-shell {
    display: flex;
    height: 100vh;
    height: 100dvh;
    padding-bottom: env(safe-area-inset-bottom, 0);
    overflow: hidden;
    background: var(--surface-page);
  }

  .sj-shell-content {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    height: 100%;
    overflow: hidden;
  }

  .sj-shell-body {
    flex: 1;
    min-height: 0;
    display: flex;
    overflow: hidden;
  }

  .sj-primary-pane {
    flex: 1;
    min-width: 0;
    height: 100%;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    position: relative; /* anchors ComposeScreen overlay */
  }

  .sj-compose-error-overlay {
    position: absolute;
    inset: 0;
    z-index: 100;
    display: flex;
    flex-direction: column;
    background: var(--surface-card);
  }

  .sj-compose-error-overlay--minimized {
    display: none;
  }

  .sj-main-content {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
  }

  .sj-main-content:focus {
    outline: none;
  }

  .sj-reminders-error {
    position: fixed;
    right: var(--space-4);
    bottom: var(--space-4);
    z-index: 800;
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-2);
    max-width: calc(100vw - 2 * var(--space-4));
    padding: var(--space-3);
    background: var(--surface-card);
    border: 1px solid var(--border-default);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-md);
  }

  .sj-unauthenticated-content {
    height: 100vh;
    height: 100dvh;
    min-height: 0;
    overflow-y: auto;
    overscroll-behavior-y: contain;
  }

  .sj-draft-recovery-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: var(--space-2) var(--space-4);
    padding: var(--space-2) var(--space-4);
    background: var(--info-bg);
    border-bottom: 1px solid var(--border-default);
    color: var(--info-fg);
    font-size: var(--text-sm);
  }

  .sj-draft-recovery-banner__text {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .sj-draft-recovery-banner__actions {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    min-width: 0;
  }
</style>
