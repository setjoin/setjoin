import { beforeEach, describe, expect, it, vi } from 'vitest';
import { jmapCall } from '$lib/jmap/client';
import { DirectoryAccessError, searchParticipants, validateParticipants, type Participant } from './participants';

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
  it('treats HTTP 401 and 403 from the client as directory access loss', async () => {
    for (const status of [401, 403] as const) {
      mockedJmapCall.mockRejectedValueOnce(
        Object.assign(new Error(`JMAP error: ${status}`), { status }),
      );
      const error = await searchParticipants('71', 'Alex', 1, new AbortController().signal, () => true)
        .catch((reason: unknown) => reason);
      expect(error).toBeInstanceOf(DirectoryAccessError);
      expect((error as DirectoryAccessError).status).toBe(status);
    }
    expect(mockedJmapCall).toHaveBeenCalledTimes(2);
  });

  it.each(['forbidden', 'accountNotFound', 'unknownMethod'])('treats an exact %s reply as directory access loss', async (type) => {
    mockedJmapCall.mockResolvedValue({
      methodResponses: [['error', { type }, 'people']],
    } as unknown as JmapReply);
    const error = await searchParticipants('71', 'Alex', 1, new AbortController().signal, () => true)
      .catch((reason: unknown) => reason);
    expect(error).toBeInstanceOf(DirectoryAccessError);
    expect((error as DirectoryAccessError).status).toBe(403);
  });

  it('does not treat other JMAP errors, wrong call ids or mismatched replies as access loss', async () => {
    const payloads: JmapReply[] = [
      { methodResponses: [['error', { type: 'serverFail' }, 'people']] } as unknown as JmapReply,
      { methodResponses: [['error', { type: 'unknownMethod' }, 'wrong']] } as unknown as JmapReply,
      { methodResponses: [['error', { type: 'forbidden' }, 'other']] } as unknown as JmapReply,
      reply('other', [], 'ContactCard/directorySearch', 'people'),
      reply('71', [], 'ContactCard/directoryMembers', 'people'),
      { methodResponses: [['ContactCard/directorySearch', { type: 'forbidden' }, 'people']] } as unknown as JmapReply,
    ];
    for (const payload of payloads) {
      mockedJmapCall.mockResolvedValue(payload);
      const error = await searchParticipants('71', 'Alex', 1, new AbortController().signal, () => true)
        .catch((reason: unknown) => reason);
      expect(error).toBeInstanceOf(Error);
      expect(error).not.toBeInstanceOf(DirectoryAccessError);
    }
  });

  it('treats the device block from the JMAP client as directory access loss', async () => {
    mockedJmapCall.mockRejectedValue(new Error('device_blocked'));
    const error = await searchParticipants('71', 'Alex', 1, new AbortController().signal, () => true)
      .catch((reason: unknown) => reason);
    expect(error).toBeInstanceOf(Error);
    expect(error).toBeInstanceOf(DirectoryAccessError);
    expect((error as DirectoryAccessError).status).toBe(403);
    expect((error as Error).message).not.toContain('device_blocked');
  });

  it('enforces cancellation before dispatch and after awaiting the lookup', async () => {
    const aborted = new AbortController();
    aborted.abort();
    await expect(searchParticipants('71', 'Alex', 1, aborted.signal, () => true))
      .rejects.toThrow('Participant search was aborted');
    expect(mockedJmapCall).not.toHaveBeenCalled();

    let finish!: (value: JmapReply) => void;
    const pending = new Promise<JmapReply>((resolve) => { finish = resolve; });
    mockedJmapCall.mockReturnValue(pending);
    const controller = new AbortController();
    const lookup = searchParticipants('71', 'Alex', 1, controller.signal, () => true);
    await Promise.resolve();
    expect(mockedJmapCall).toHaveBeenCalledTimes(1);
    controller.abort();
    finish(reply('71', [{ id: '42', displayName: 'Alex', email: 'sample@example.test' }]));
    await expect(lookup).rejects.toThrow('Participant search was aborted');
  });

  it('rejects retirement before dispatch and after the lookup resolves', async () => {
    await expect(searchParticipants('71', 'Alex', 1, new AbortController().signal, () => false))
      .rejects.toThrow('Participant search is no longer current');
    expect(mockedJmapCall).not.toHaveBeenCalled();

    mockedJmapCall.mockResolvedValue(reply('71', []));
    let live = true;
    const lookup = searchParticipants('71', 'Alex', 1, new AbortController().signal, () => live);
    live = false;
    await expect(lookup).rejects.toThrow('Participant search is no longer current');
    expect(mockedJmapCall).toHaveBeenCalledTimes(1);
  });

  it('accepts 20 valid results and rejects more than 20', async () => {
    const rows = (count: number) => Array.from({ length: count }, (_, index) => ({
      id: String(42 + index),
      displayName: 'Alex',
      email: `person${index}@example.test`,
    }));
    mockedJmapCall.mockResolvedValueOnce(reply('71', rows(20)));
    await expect(searchParticipants('71', 'Alex', 1, new AbortController().signal, () => true))
      .resolves.toHaveLength(20);
    mockedJmapCall.mockResolvedValueOnce(reply('71', rows(21)));
    await expect(searchParticipants('71', 'Alex', 1, new AbortController().signal, () => true))
      .rejects.toThrow('Participant search returned an invalid response');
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
