import { describe, expect, it } from 'vitest';
import type { Action } from './migrationChoices';
import { filesProblem, isTerminal, legalActions, sourceList, validMode, validPort } from './migrationChoices';

const MiB = 1024 * 1024;
const multipartOverhead = 16 * 1024;
const maxUpload = 64 * MiB;

function sizedFile(name: string, size: number): File {
  const file = new File([], name);
  Object.defineProperty(file, 'size', { value: size });
  return file;
}

const ics = (size: number): File => sizedFile('calendar.ics', size);
const vcf = (size: number): File => sizedFile('contacts.vcf', size);

describe('migrationChoices', () => {
  it.each([
    ['1', 1],
    ['993', 993],
    ['65535', 65535],
    ['', null],
    ['0', null],
    ['65536', null],
    ['100000', null],
    ['-1', null],
    ['+1', null],
    ['1.5', null],
    ['1e3', null],
    [' 993', null],
    ['993 ', null],
    ['0993', null],
    ['abc', null],
  ])('validPort(%j) returns %j', (text, expected) => {
    expect(validPort(text)).toBe(expected);
  });

  it('validMode admits exactly tls and starttls', () => {
    expect(validMode('tls')).toBe(true);
    expect(validMode('starttls')).toBe(true);
  });

  it.each(['none', '', 'plaintext', 'ssl', 'TLS', 'STARTTLS'])('validMode(%j) is false', (mode) => {
    expect(validMode(mode)).toBe(false);
  });

  it('filesProblem rejects empty selections', () => {
    expect(filesProblem(null, null)).toBe('empty');
    expect(filesProblem(ics(0), null)).toBe('empty');
    expect(filesProblem(null, vcf(0))).toBe('empty');
    expect(filesProblem(ics(0), vcf(0))).toBe('empty');
  });

  it('filesProblem admits safe nonempty selections', () => {
    expect(filesProblem(ics(1), null)).toBeNull();
    expect(filesProblem(null, vcf(1))).toBeNull();
    expect(filesProblem(ics(1), vcf(1))).toBeNull();
    expect(filesProblem(ics(maxUpload - multipartOverhead - 1), null)).toBeNull();
  });

  it('filesProblem rejects sizes beyond the multipart allowance', () => {
    expect(filesProblem(ics(maxUpload - multipartOverhead + 1), null)).toBe('large');
    expect(filesProblem(ics(maxUpload), null)).toBe('large');
    expect(filesProblem(null, vcf(maxUpload))).toBe('large');
    expect(filesProblem(ics(32 * MiB), vcf(32 * MiB))).toBe('large');
  });

  it('sourceList includes imap and only nonempty selected categories', () => {
    expect(sourceList(null, null)).toBe('imap');
    expect(sourceList(ics(0), vcf(0))).toBe('imap');
    expect(sourceList(ics(1), null)).toBe('imap|ics');
    expect(sourceList(null, vcf(1))).toBe('imap|vcf');
    expect(sourceList(ics(1), vcf(1))).toBe('imap|ics|vcf');
    expect(sourceList(ics(0), vcf(1))).toBe('imap|vcf');
    expect(sourceList(ics(1), vcf(0))).toBe('imap|ics');
  });

  const statuses: Array<[string, Action[], boolean]> = [
    ['none', [], false],
    ['pending', ['cancel'], false],
    ['testing', ['cancel'], false],
    ['fetching', ['pause', 'cancel'], false],
    ['importing', ['pause', 'cancel'], false],
    ['paused', ['resume', 'cancel'], false],
    ['completed', [], true],
    ['failed', [], true],
    ['cancelled', [], true],
    ['unexpected', [], false],
  ];

  it.each(statuses)('status %s permits %j and terminal=%j', (status, actions, terminal) => {
    expect(legalActions(status)).toEqual(actions);
    expect(isTerminal(status)).toBe(terminal);
  });
});
