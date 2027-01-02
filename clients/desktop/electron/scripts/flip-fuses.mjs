// electron-builder `afterPack` hook — flips the locked Electron fuse set on the
// packaged binary (ADR-013 invariant 1). Runs only in real packaging (dist must
// be built first); the CI read-back (`@electron/fuses` getCurrentFuseWire) is the
// gate that fails the build on drift. Not exercised in the sandbox (no packaging).
import path from 'node:path';
import { flipAppFuses } from '../dist/security/fuses.js';

export default async function afterPack(context) {
	const { appOutDir, electronPlatformName, packager } = context;
	const name = packager.appInfo.productFilename;
	let binary;
	switch (electronPlatformName) {
		case 'darwin':
			// @electron/fuses resolves the framework inside the app bundle.
			binary = path.join(appOutDir, `${name}.app`);
			break;
		case 'win32':
			binary = path.join(appOutDir, `${name}.exe`);
			break;
		case 'linux':
			// LinuxPackager names the executable independently of productFilename.
			binary = path.join(appOutDir, packager.executableName);
			break;
		default:
			throw new Error(`flip-fuses: unknown platform ${electronPlatformName}`);
	}
	await flipAppFuses(binary);
}
