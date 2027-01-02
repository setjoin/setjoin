import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import AppsPage from './+page.svelte';
import { jmapSession, sessionResolved } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';
import { authResolution, user } from '$lib/stores/auth';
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

function guestSession(apps: Partial<Record<string, boolean>>): JmapSession {
  const doc = { ...sessionWith(apps), isGuest: true };
  Reflect.deleteProperty(doc, 'username');
  return doc;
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

  it('sends an auth-only administrator directly to the granted console', async () => {
    user.update((u) => u && { ...u, isAdmin: true });
    const session = sessionWith({});
    session.capabilities = {
      'urn:setjoin:params:jmap:mail': { admin: { consoles: ['auth'], permissions: ['users.read'] } },
    };
    jmapSession.set(session);
    render(AppsPage);
    const link = screen.getByRole('link', { name: /Admin/ });
    expect(link).toHaveAttribute('href', '/admin/users');
    jmapSession.set(sessionWith({}));
    await tick();
    expect(link).toHaveAttribute('href', '/admin');
  });

  it.each([
    ['access', 'chat.compliance_manage', '/admin/chat-compliance'],
    ['access', 'drive.view', '/admin/drive'],
    ['access', 'roles.manage', '/admin/roles'],
    ['system', 'office.view', '/admin/office'],
    ['mail', 'exchange.assessment.read', '/admin/exchange-replacement'],
    ['auth', 'identity.write', '/admin/identity'],
  ])('selects a permitted %s page for %s and hides the tile on permission loss', async (id, permission, path) => {
    user.update((u) => u && { ...u, isAdmin: true });
    const discover = (permissions: string[]) => jmapSession.set({
      ...sessionWith({}),
      capabilities: { 'urn:setjoin:params:jmap:mail': { admin: { consoles: [id], permissions } } },
    });
    discover([permission]);
    render(AppsPage);
    expect(screen.getByRole('link', { name: /Admin/ })).toHaveAttribute('href', path);
    discover([]);
    await tick();
    expect(screen.queryByRole('link', { name: /Admin/ })).toBeNull();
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
    expect(screen.queryByText(/集合|合集集/)).toBeNull();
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

  it('waits for the current shell discovery without starting another one', async () => {
    const original = get(authResolution);
    const read = vi.fn();
    vi.stubGlobal('fetch', read);
    try {
      authResolution.set({
        state: 'authenticated', attempt: 1, user: { email: 'a@b.com', isAdmin: false, hasMailbox: true }
      });
      render(AppsPage);
      expect(screen.getByRole('status')).toHaveTextContent(/loading/i);
      expect(screen.queryByRole('link')).toBeNull();
      jmapSession.set(sessionWith({ calendar: true }));
      sessionResolved.set(true);
      await tick();
      expect(screen.getByText('Calendar')).toBeVisible();
      expect(read).not.toHaveBeenCalled();
    } finally {
      authResolution.set(original);
    }
  });

  it('ignores a late document for a different account and fetches only on the new owner’s retry', async () => {
    const previous = Promise.withResolvers<Response>();
    const replacement = { ...sessionWith({ calendar: true }), username: 'next@example.test' };
    const read = vi.fn().mockReturnValueOnce(previous.promise)
      .mockResolvedValueOnce(Response.json(replacement));
    vi.stubGlobal('fetch', read);
    sessionResolved.set(true);
    render(AppsPage);
    const retry = screen.getByRole('button', { name: 'Retry' });
    retry.click();
    retry.click();
    await tick();
    await vi.waitFor(() => expect(read).toHaveBeenCalledTimes(1));
    user.update((u) => u && { ...u, email: replacement.username, isAdmin: true });
    sessionResolved.set(false);
    await tick();
    expect(screen.getByRole('status')).toHaveTextContent(/loading/i);
    previous.resolve(Response.json(sessionWith({ mail: true })));
    expect(await screen.findByRole('alert')).toHaveTextContent(/apps/i);
    expect(screen.queryByRole('link')).toBeNull();
    expect(screen.queryByText('No apps available')).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('Calendar')).toBeVisible();
    expect(screen.getByText('Admin')).toBeVisible();
    expect(screen.queryByText('Mail')).toBeNull();
    expect(read).toHaveBeenCalledTimes(2);
  });

  it('does not authorize an admin tile with malformed app flags or an unsuccessful refresh', async () => {
    const malformed = sessionWith({ mail: true });
    Object.assign(malformed.effectiveCapabilities?.apps ?? {}, { chat: 'true' });
    jmapSession.set(malformed);
    sessionResolved.set(true);
    user.update((u) => u && { ...u, isAdmin: true });
    const read = vi.fn().mockRejectedValueOnce(new Error('offline'));
    vi.stubGlobal('fetch', read);
    render(AppsPage);
    expect(screen.queryByRole('link')).toBeNull();
    expect(read).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/apps/i);
    expect(screen.queryByRole('link')).toBeNull();
    expect(screen.queryByText('No apps available')).toBeNull();
    expect(read).toHaveBeenCalledTimes(1);
  });

  it('uses the guest discovery shape without a username and never adds admin', () => {
    user.update((u) => u && { ...u, accountType: 'guest', isAdmin: true });
    jmapSession.set(guestSession({ chat: true, mail: true }));
    render(AppsPage);
    expect(screen.getAllByRole('link')).toHaveLength(1);
    expect(screen.getByRole('link')).toHaveAttribute('href', '/chat');
  });

  it.each(['true', 1, null])('rejects a malformed isGuest flag (%j) even for a matching admin username', (flag) => {
    user.update((u) => u && { ...u, isAdmin: true });
    const doc = sessionWith({ mail: true });
    Object.assign(doc, { isGuest: flag });
    jmapSession.set(doc);
    render(AppsPage);
    expect(screen.getByRole('alert')).toHaveTextContent(/apps/i);
    expect(screen.getByRole('button', { name: 'Retry' })).toBeVisible();
    expect(screen.queryByRole('link')).toBeNull();
    expect(screen.queryByText('No apps available')).toBeNull();
  });

  it('retires a username-less guest document and its branding when the guest changes', async () => {
    user.update((u) => u && { ...u, accountType: 'guest' });
    const doc = guestSession({ chat: true });
    doc.branding = { name: 'First workspace', logoUrl: '' };
    jmapSession.set(doc);
    sessionResolved.set(true);
    render(AppsPage);
    expect(screen.getByRole('link')).toHaveAttribute('href', '/chat');
    expect(screen.getByText('First workspace')).toBeVisible();

    user.update((u) => u && { ...u, email: 'next@example.test' });
    await tick();
    expect(screen.queryByRole('link')).toBeNull();
    expect(screen.queryByText('First workspace')).toBeNull();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeVisible();

    jmapSession.set(guestSession({ meet: true }));
    await tick();
    expect(screen.getByRole('link')).toHaveAttribute('href', '/meet');
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('rejects a username-less reply to the previous guest’s retry', async () => {
    const previous = Promise.withResolvers<Response>();
    const read = vi.fn().mockReturnValueOnce(previous.promise);
    vi.stubGlobal('fetch', read);
    user.update((u) => u && { ...u, accountType: 'guest' });
    sessionResolved.set(true);
    render(AppsPage);
    await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await vi.waitFor(() => expect(read).toHaveBeenCalledTimes(1));
    user.update((u) => u && { ...u, email: 'next@example.test' });
    sessionResolved.set(false);
    await tick();
    expect(screen.getByRole('status')).toHaveTextContent(/loading/i);
    previous.resolve(Response.json(guestSession({ chat: true })));
    expect(await screen.findByRole('alert')).toHaveTextContent(/apps/i);
    expect(screen.queryByRole('link')).toBeNull();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeVisible();
    expect(read).toHaveBeenCalledTimes(1);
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
