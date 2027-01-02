import { SvelteSet } from 'svelte/reactivity';
import { describe, it, expect } from 'vitest';
import {
  APP_IDS,
  explicitlyEnabledApps,
  isJmapMethodCall,
  JMAP_METHOD_NAME_LIST,
  type AppId,
  type EffectiveCapabilitiesPayload,
  type JmapMethodCall,
  type JmapResponse,
} from './jmap';

describe('JMAP wire validation', () => {
  it('keeps the runtime method list in sync with the JmapMethodName union', () => {
    // The union derives from the tuple, so this is a shape/ceiling guard:
    // every entry is a plausible JMAP name and there are no duplicates.
    const names = new SvelteSet<string>(JMAP_METHOD_NAME_LIST);
    expect(names.size).toBe(JMAP_METHOD_NAME_LIST.length);
    for (const name of JMAP_METHOD_NAME_LIST) expect(name).toMatch(/^[A-Za-z]+\/[a-zA-Z]+$/);
  });

  it('retains trash recovery while removing the former MIME and witness calls', () => {
    for (const method of ['Email/recover', 'Email/purge', 'Email/deletedQuery']) {
      expect(isJmapMethodCall([method, { accountId: '7' }, 'c0'])).toBe(true);
    }
    for (const method of ['Continuity/get', 'Continuity/present', 'Email/recoveryReceipt']) {
      expect(isJmapMethodCall([method, { accountId: '7' }, 'c0'])).toBe(false);
    }
  });

  it('accepts a well-formed method call tuple from the wire', () => {
    const call: JmapMethodCall = ['Email/query', { mailboxIds: ['inbox'] }, 'c0'];
    expect(isJmapMethodCall(call)).toBe(true);
  });

  it('rejects arrays in place of the JMAP arguments object', () => {
    expect(isJmapMethodCall(['Email/get', [], 'c0'])).toBe(false);
    expect(isJmapMethodCall(['Email/get', [{ ids: ['1'] }], 'c0'])).toBe(false);
    expect(isJmapMethodCall(['Email/get', { ids: ['1'] }, 'c0'])).toBe(true);
  });

  it('allows method errors only on the response side', () => {
    const response: JmapResponse = {
      methodResponses: [['error', { type: 'invalidArguments' }, 'c0']],
    };
    expect(isJmapMethodCall(response.methodResponses[0])).toBe(false);
  });

  it('rejects blind-cast garbage: wrong name, arity, args or call id', () => {
    expect(isJmapMethodCall(['Bogus/method', {}, 'c0'])).toBe(false);
    expect(isJmapMethodCall(['Email/query', {}, ''])).toBe(false);
    expect(isJmapMethodCall(['Email/query', {}, 7])).toBe(false);
    expect(isJmapMethodCall(['Email/query', {}, 'c0', 'extra'])).toBe(false);
    expect(isJmapMethodCall(['Email/query', {},])).toBe(false);
    expect(isJmapMethodCall(['Email/query', null, 'c0'])).toBe(false);
    expect(isJmapMethodCall(['Email/query', 'args', 'c0'])).toBe(false);
    expect(isJmapMethodCall('Email/query')).toBe(false);
    expect(isJmapMethodCall(null)).toBe(false);
  });
});

describe('explicitlyEnabledApps (fail-closed capability derivation)', () => {
  const payload = (apps: Partial<Record<AppId, boolean>>): EffectiveCapabilitiesPayload => ({
    apps,
    features: {},
  });

  it('enables only apps the server explicitly asserts true', () => {
    expect(
      explicitlyEnabledApps(payload({ mail: true, drive: true, chat: false })),
    ).toEqual(['mail', 'drive']);
  });

  it('treats absent keys as disabled — the strict counterpart of the B8 default-allow window', () => {
    expect(explicitlyEnabledApps(payload({}))).toEqual([]);
    expect(explicitlyEnabledApps(payload({ mail: undefined, calendar: true }))).toEqual(['calendar']);
  });

  it('returns no apps for a missing or null app map', () => {
    expect(explicitlyEnabledApps(JSON.parse('{"features":{}}'))).toEqual([]);
    expect(explicitlyEnabledApps(JSON.parse('{"apps":null,"features":{}}'))).toEqual([]);
  });

  it('ignores inherited app maps and inherited enablement flags', () => {
    expect(explicitlyEnabledApps(Object.create(payload({ mail: true })))).toEqual([]);
    const apps = Object.create({ mail: true });
    apps.drive = true;
    expect(explicitlyEnabledApps(payload(apps))).toEqual(['drive']);
  });

  it('requires explicit Notes capability', () => {
    expect(explicitlyEnabledApps(payload({ notes: false }))).toEqual([]);
    expect(explicitlyEnabledApps(payload({ notes: true }))).toEqual(['notes']);
  });

  it('returns apps in canonical APP_IDS order', () => {
    expect(explicitlyEnabledApps(payload({ meet: true, mail: true, chat: true }))).toEqual([
      'mail',
      'chat',
      'meet',
    ]);
    expect(APP_IDS[0]).toBe('mail');
  });
});
