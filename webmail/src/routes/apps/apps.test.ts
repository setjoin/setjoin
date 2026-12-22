import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import AppsPage from './+page.svelte';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';
import { user } from '$lib/stores/auth';
import type { JmapSession } from '$lib/types/jmap';

vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

function sessionWith(apps: Partial<Record<string, boolean>>): JmapSession {
  return {
    apiUrl: '',
    downloadUrl: '',
    uploadUrl: '',
    eventSourceUrl: '',
    state: '',
    accounts: {},
    primaryAccounts: {},
    username: 'a@b.com',
    capabilities: {},
    branding: { name: 'SetJoin', logoUrl: '' },
    effectiveCapabilities: {
      // Every AppId defaults false here so tests explicitly opt in to the
      // apps they want enabled (matching strict capability hydration).
      apps: {
        mail: false, calendar: false, contacts: false, tasks: false,
        approvals: false, drive: false, chat: false, meet: false,
        ...apps,
      },
      features: {},
    },
  } as JmapSession;
}

describe('apps launcher gating', () => {
  beforeEach(() => {
    sessionResolved.set(false);
    jmapSession.set(null);
    user.set({ email: 'a@b.com', isAdmin: false } as never);
  });

  it('renders only the apps the effective-capabilities list enables', () => {
    jmapSession.set(sessionWith({ mail: true, calendar: true }));
    render(AppsPage);
    expect(screen.getByText('Mail')).toBeTruthy();
    expect(screen.getByText('Calendar')).toBeTruthy();
    expect(screen.queryByText('Contacts')).toBeNull();
    expect(screen.queryByText('Tasks')).toBeNull();
  });

  it('hides every app tile when no app is entitled (and not admin)', () => {
    jmapSession.set(sessionWith({}));
    render(AppsPage);
    expect(screen.queryByText('Mail')).toBeNull();
    expect(screen.queryByText('Calendar')).toBeNull();
    expect(screen.getByText('No apps available')).toBeTruthy();
  });

  it('renders the approvals/drive/chat/meet tiles when entitled (regression: the launcher used to hard-code a stale 4-app subset)', () => {
    jmapSession.set(sessionWith({ approvals: true, drive: true, chat: true, meet: true }));
    render(AppsPage);
    expect(screen.getByText('Approvals')).toBeTruthy();
    expect(screen.getByText('Drive')).toBeTruthy();
    expect(screen.getByText('Chat')).toBeTruthy();
    expect(screen.getByText('Meet')).toBeTruthy();
    expect(screen.queryByText('Mail')).toBeNull();
  });

  it('shows the Admin tile from isAdmin independent of app capabilities', () => {
    jmapSession.set(sessionWith({}));
    user.set({ email: 'a@b.com', isAdmin: true } as never);
    render(AppsPage);
    expect(screen.getByText('Admin')).toBeTruthy();
  });

  it('reads branding from the shared session store (no second fetch needed)', () => {
    const s = sessionWith({ mail: true });
    s.branding = { name: 'Acme Mail', logoUrl: '' };
    jmapSession.set(s);
    render(AppsPage);
    // brand name from the store, not a hardcoded default
    expect(get(jmapSession)?.branding?.name).toBe('Acme Mail');
    expect(screen.getByText('Acme Mail')).toBeTruthy();
  });

  it('renders the launcher tagline in the active interface language', () => {
    jmapSession.set(sessionWith({ mail: true }));
    render(AppsPage);
    expect(screen.getByRole('heading', { name: 'Apps' })).toBeVisible();
    expect(screen.getByText('SetJoin')).toBeVisible();
    expect(screen.queryByText('集合')).toBeNull();
    expect(screen.getByText('Workspace')).toBeVisible();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setLocale('en');
    sessionResolved.set(false);
  });

  it('keeps all tiles hidden while reading permissions, then retries without treating a failure as zero access', async () => {
    const first = Promise.withResolvers<Response>();
    const read = vi.fn().mockReturnValueOnce(first.promise)
      .mockResolvedValueOnce(Response.json(sessionWith({ calendar: true })));
    vi.stubGlobal('fetch', read);
    user.update((u) => u && { ...u, isAdmin: true });
    render(AppsPage);
    expect(screen.getByRole('status')).toHaveTextContent(/loading/i);
    expect(screen.queryByText('No apps available')).toBeNull();
    expect(screen.queryByRole('link')).toBeNull();
    first.resolve(Response.json({}, { status: 503 }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/apps/i);
    expect(screen.queryByRole('link')).toBeNull();
    expect(screen.queryByText('No apps available')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('Calendar')).toBeVisible();
    expect(screen.getByText('Admin')).toBeVisible();
    expect(screen.queryByText('Mail')).toBeNull();
    expect(read).toHaveBeenCalledTimes(2);
  });

  it('keeps retry available after another invalid permissions response', async () => {
    const invalid = sessionWith({});
    delete invalid.effectiveCapabilities;
    jmapSession.set(invalid);
    sessionResolved.set(true);
    const read = vi.fn().mockResolvedValueOnce(Response.json(invalid))
      .mockResolvedValueOnce(Response.json(sessionWith({})));
    vi.stubGlobal('fetch', read);
    render(AppsPage);
    expect(screen.queryByText('No apps available')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/apps/i);
    await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('No apps available')).toBeVisible();
    expect(read).toHaveBeenCalledTimes(2);
  });

  it('keeps the guest surface limited to its supported and enabled apps', () => {
    user.update((u) => u && { ...u, accountType: 'guest' });
    jmapSession.set({ ...sessionWith({ mail: true, chat: true, drive: true }), isGuest: true });
    render(AppsPage);
    expect(screen.getByText('Chat')).toBeVisible();
    expect(screen.queryByText('Mail')).toBeNull();
    expect(screen.queryByText('Drive')).toBeNull();
    expect(screen.queryByText('Meet')).toBeNull();
  });

  it('localizes sign out without changing the configured brand', () => {
    setLocale('zh');
    const doc = sessionWith({});
    doc.branding = { name: 'Workspace North', logoUrl: '' };
    jmapSession.set(doc);
    render(AppsPage);
    expect(screen.getByText('Workspace North')).toBeVisible();
    expect(screen.getByText('工作台')).toBeVisible();
    expect(screen.getByRole('button', { name: '退出登录' })).toBeVisible();
  });
});
