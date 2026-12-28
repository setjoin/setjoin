import { crc32, deflateRawSync } from 'node:zlib';
import type { DriveVersion } from '$lib/drive/api';

export function driveVersion(id: number, overrides: Partial<DriveVersion> = {}): DriveVersion {
	return {
		id, parentVersionId: null, conflictOf: null, sha256: '0'.repeat(64), size: 42, author: 1,
		previewStatus: 'ready', createdAt: '2026-01-01T00:00:00Z', branchId: null, labels: [],
		deleteProtected: false, legalHoldActive: false, wormActive: false, effectiveDeleteProtected: false,
		...overrides
	};
}

// Minimal deterministic package with both stored and deflated XML.
export function officeZip(parts: Record<string, string>) {
	const records: Buffer[] = [];
	const directory: Buffer[] = [];
	let offset = 0;
	for (const [name, xml] of Object.entries(parts)) {
		const raw = Buffer.from(xml);
		const data = /\/(slides|worksheets)\//.test(name) ? deflateRawSync(raw) : raw;
		const local = Buffer.alloc(30);
		local.writeUInt32LE(0x04034b50);
		local.writeUInt16LE(20, 4);
		local.writeUInt16LE(data === raw ? 0 : 8, 8);
		local.writeUInt32LE(crc32(raw), 14);
		local.writeUInt32LE(data.length, 18);
		local.writeUInt32LE(raw.length, 22);
		local.writeUInt16LE(name.length, 26);
		const central = Buffer.alloc(46);
		central.writeUInt32LE(0x02014b50);
		local.copy(central, 6, 4, 30);
		central.writeUInt32LE(offset, 42);
		records.push(local, Buffer.from(name), data);
		directory.push(central, Buffer.from(name));
		offset += local.length + name.length + data.length;
	}
	const end = Buffer.alloc(22);
	end.writeUInt32LE(0x06054b50);
	end.writeUInt16LE(Object.keys(parts).length, 8);
	end.writeUInt16LE(Object.keys(parts).length, 10);
	end.writeUInt32LE(Buffer.concat(directory).length, 12);
	end.writeUInt32LE(offset, 16);
	return Buffer.concat([...records, ...directory, end]).toString('base64');
}
