import { beforeEach, describe, expect, it, vi } from 'vitest';
import { jmapCall } from '$lib/jmap/client';
import { searchParticipants, validateParticipants, type Participant } from './participants';

vi.mock('$lib/jmap/client', () => ({ jmapCall: vi.fn() }));

type JmapReply = Awaited<ReturnType<typeof jmapCall>>;
const mockedJmapCall = vi.mocked(jmapCall);

function reply(accountId: string, list: unknown, method = 'ContactCard/directorySearch', callId = 'people'): JmapReply {
  return { methodResponses: [[method, { accountId, list }, callId]] } as unknown as JmapReply;
}

describe('searchParticipants', () => {
  beforeEach(() => {
    mockedJmapCall.mockReset();
  });

  it('sends the exact people search scope and preserves same-name identities', async () => {
    const controller = new AbortController();
    const current = vi.fn(() => true);
    mockedJmapCall.mockResolvedValue(reply('71', [
      { id: '42', displayName: 'Alex', email: 'alex.one@example.test' },
      { id: '43', displayName: 'Alex', email: 'alex.two@example.test' },
    ]));
    await expect(searchParticipants('71', 'Alex', 1, controller.signal, current)).resolves.toEqual([
      { id: 42, name: 'Alex', email: 'alex.one@example.test' },
      { id: 43, name: 'Alex', email: 'alex.two@example.test' },
    ]);
    expect(mockedJmapCall).toHaveBeenCalledTimes(1);
    expect(mockedJmapCall).toHaveBeenCalledWith([
      ['ContactCard/directorySearch', { accountId: '71', query: 'Alex', limit: 20 }, 'people'],
    ], undefined, controller.signal, current);
  });

  it('excludes self and removed, external, guest and federated entries', async () => {
    mockedJmapCall.mockResolvedValue(reply('71', [
      { id: '42', displayName: 'Visible', email: 'visible@example.test' },
      { id: '1', displayName: 'Self', email: 'self@example.test' },
      { id: '43', displayName: 'Removed', email: 'removed@example.test', removed: true },
      { id: '44', displayName: 'External', email: 'external@example.test', external: true },
      { id: '45', displayName: 'Guest', email: 'guest@example.test', guest: true, isGuest: true },
      { id: '46', displayName: 'Federated', email: 'federated@example.test', federated: true },
    ]));
    await expect(searchParticipants('71', 'x', 1, new AbortController().signal, () => true)).resolves.toEqual([
      { id: 42, name: 'Visible', email: 'visible@example.test' },
    ]);
  });

  it('rejects malformed, noncanonical, unsafe and duplicate entries', async () => {
    const badLists: unknown[] = [
      'not-an-array',
      [null],
      [{ id: '042', displayName: 'A', email: 'a@example.test' }],
      [{ id: '9007199254740992', displayName: 'A', email: 'a@example.test' }],
      [{ id: '0', displayName: 'A', email: 'a@example.test' }],
      [{ id: '42', displayName: 'A', email: 1 }],
      [{ id: '42', displayName: null, email: 'a@example.test' }],
      [
        { id: '42', displayName: 'A', email: 'a@example.test' },
        { id: '42', displayName: 'A', email: 'a@example.test' },
      ],
    ];
    for (const list of badLists) {
      mockedJmapCall.mockResolvedValue(reply('71', list));
      await expect(searchParticipants('71', 'x', 1, new AbortController().signal, () => true)).rejects.toThrow();
    }
  });

  it('rejects wrong JMAP method, call id, account and multiple results', async () => {
    const wrongMethod = reply('71', [], 'ContactCard/directoryMembers', 'people');
    const wrongCall = reply('71', [], 'ContactCard/directorySearch', 'other');
    const wrongAccount = reply('other', [], 'ContactCard/directorySearch', 'people');
    const empty: JmapReply = { methodResponses: [] } as unknown as JmapReply;
    const multiple: JmapReply = {
      methodResponses: [
        ['ContactCard/directorySearch', { accountId: '71', list: [] }, 'people'],
        ['ContactCard/directorySearch', { accountId: '71', list: [] }, 'people'],
      ],
    } as unknown as JmapReply;
    for (const payload of [wrongMethod, wrongCall, wrongAccount, empty, multiple]) {
      mockedJmapCall.mockResolvedValue(payload);
      await expect(searchParticipants('71', 'x', 1, new AbortController().signal, () => true)).rejects.toThrow();
    }
  });
  it('does not expose raw JMAP error text', async () => {
    mockedJmapCall.mockResolvedValue(reply('71', 'sensitive detail'));
    const error = await searchParticipants('71', 'x', 1, new AbortController().signal, () => true).catch((reason: unknown) => reason);
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).not.toContain('sensitive detail');
  });

  it('does not request without a trimmed query, account and current scope', async () => {
    const controller = new AbortController();
    const cases: Array<[string, string, boolean]> = [
      ['71', '', true],
      ['71', '   ', true],
      ['', 'Alex', true],
      ['71', 'Alex', false],
    ];
    for (const [accountId, query, live] of cases) {
      await searchParticipants(accountId, query, 1, controller.signal, () => live).catch(() => undefined);
      expect(mockedJmapCall).not.toHaveBeenCalled();
    }
  });

  it('rejects a result that becomes stale while the lookup is in flight', async () => {
    let finish!: (value: JmapReply) => void;
    const pending = new Promise<JmapReply>((resolve) => { finish = resolve; });
    mockedJmapCall.mockReturnValue(pending);
    let live = true;
    const lookup = searchParticipants('71', 'Alex', 1, new AbortController().signal, () => live);
    await Promise.resolve();
    expect(mockedJmapCall).toHaveBeenCalledTimes(1);
    live = false;
    finish(reply('71', [{ id: '42', displayName: 'Alex', email: 'alex@example.test' }]));
    await expect(lookup).rejects.toThrow();
  });
});

describe('validateParticipants', () => {
  const choices: Participant[] = [
    { id: 1, name: 'Self', email: 'self@example.test' },
    { id: 42, name: 'Alex', email: 'alex.one@example.test' },
    { id: 43, name: 'Alex', email: 'alex.two@example.test' },
    { id: 44, name: 'Bea', email: 'bea@example.test' },
  ];
  const selectable = choices.slice(1);

  it('returns the exact verified identities and distinguishing emails', () => {
    expect(validateParticipants(' 42, 43 ,44 ', selectable, [7], 1)).toEqual({
      ok: true,
      people: [choices[1], choices[2], choices[3]],
    });
  });

  it('rejects malformed, out-of-range and incomplete tokens atomically', () => {
    const invalid = ['', ' ', ',42', '42,', '42,,43', '0', '042', '+42', '-42', '42.0', '1e2', '9007199254740992', 'abc'];
    for (const raw of invalid) {
      expect(validateParticipants(raw, selectable, [], 1)).toEqual({ ok: false, reason: 'invalid' });
    }
  });

  it('rejects duplicate tokens without returning a partial selection', () => {
    expect(validateParticipants('42, 43, 42', selectable, [], 1)).toEqual({ ok: false, reason: 'duplicate' });
  });

  it('excludes unknown, self, external and already joined users', () => {
    expect(validateParticipants('99', selectable, [], 1)).toEqual({ ok: false, reason: 'unavailable' });
    expect(validateParticipants('42, 99', selectable, [], 1)).toEqual({ ok: false, reason: 'unavailable' });
    expect(validateParticipants('1', choices, [], 1).ok).toBe(false);
    expect(validateParticipants('42, 43', selectable, [42], 1).ok).toBe(false);
  });
});
