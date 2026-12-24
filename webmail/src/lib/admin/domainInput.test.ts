import { describe, expect, it } from 'vitest';
import {
	canonicalDomainName,
	domainNameProblem,
	errorStatus,
	formatByteSize,
	isDomainNameRejection,
	isValidDomainName,
	normalizePolicyDomain,
	parseMessageBytes,
} from './domainInput';

describe('admin domain input rules', () => {
	it('canonicalizes names like the server and treats policy entries case- and root-dot-insensitively', () => {
		expect(canonicalDomainName('  Example.COM ')).toBe('example.com');
		expect(normalizePolicyDomain(' Example.COM. ')).toBe('example.com');
		expect(normalizePolicyDomain('example.com...')).toBe('example.com');
		expect(normalizePolicyDomain('example.com')).toBe('example.com');
	});

	it('normalizes whitespace around trailing root dots before validation and identity checks', () => {
		expect(normalizePolicyDomain('Secure.Example .')).toBe('secure.example');
		expect(normalizePolicyDomain('secure.example. ')).toBe('secure.example');
		expect(normalizePolicyDomain(' Secure.Example . . ')).toBe('secure.example');
		expect(isValidDomainName(normalizePolicyDomain('Secure.Example .'))).toBe(true);
		expect(domainNameProblem(normalizePolicyDomain('secure.example. '))).toBe('');
	});

	it.each([
		'example.com',
		'EXAMPLE.TEST',
		'mail.sub-domain.example',
		'xn--bcher-kva.example',
		'a.io',
	])('accepts valid domain name %s', (name) => {
		expect(isValidDomainName(name)).toBe(true);
		expect(domainNameProblem(name)).toBe('');
	});

	it.each([
		'',
		'   ',
		'localhost',
		'bad name.example',
		'example..test',
		'.example.test',
		'example.test.',
		'-bad.example',
		'bad-.example',
		'example.1',
		'example.xn--',
	])('rejects invalid domain name %j', (name) => {
		expect(isValidDomainName(name)).toBe(false);
		expect(domainNameProblem(name)).toBe(name.trim() ? 'invalid' : 'required');
	});

	it('parses only positive safe-integer byte counts and keeps empty distinct from zero', () => {
		expect(parseMessageBytes('52428800')).toEqual({ bytes: 52428800, problem: '' });
		expect(parseMessageBytes(' 2048 ')).toEqual({ bytes: 2048, problem: '' });
		expect(parseMessageBytes('')).toEqual({ bytes: null, problem: 'required' });
		expect(parseMessageBytes('   ')).toEqual({ bytes: null, problem: 'required' });
		for (const raw of ['0', '-5', '1.5', '12abc', '9007199254740993', '+7']) {
			expect(parseMessageBytes(raw), raw).toEqual({ bytes: null, problem: 'invalid' });
		}
	});

	it('formats exact byte counts and only adds MiB when the count is exact', () => {
		expect(formatByteSize(2048)).toBe('2,048 bytes');
		expect(formatByteSize(1048576)).toBe('1,048,576 bytes (1 MiB)');
		expect(formatByteSize(10485760)).toBe('10,485,760 bytes (10 MiB)');
		expect(formatByteSize(1048577)).toBe('1,048,577 bytes');
		expect(formatByteSize(0)).toBe('0 bytes');
	});

	it.each([
		'domain name is required',
		'domain must not be empty',
		'domain must contain at least one dot',
		'domain exceeds 253 characters',
		'domain contains control character',
		'domain label must not be empty',
		'domain label exceeds 63 characters',
		'domain label starts with hyphen',
		'domain label ends with hyphen',
		'domain label contains invalid character',
		'invalid domain suffix',
	])('classifies %j as a domain-name rejection', (message) => {
		expect(isDomainNameRejection(message)).toBe(true);
	});

	it.each([
		'invalid domain policy',
		'invalid JSON',
		'invalid domain id',
		'no fields to update',
		'Request failed (400)',
		'',
	])('does not classify %j as a domain-name rejection', (message) => {
		expect(isDomainNameRejection(message)).toBe(false);
	});

	it('reads only numeric HTTP status values attached to thrown errors', () => {
		expect(errorStatus(Object.assign(new Error('denied'), { status: 403 }))).toBe(403);
		expect(errorStatus(new Error('plain'))).toBeUndefined();
		expect(errorStatus({ status: '403' })).toBeUndefined();
		expect(errorStatus(null)).toBeUndefined();
	});
});
