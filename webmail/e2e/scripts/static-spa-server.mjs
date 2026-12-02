import { readFile, stat } from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_BUILD_DIR = path.resolve(__dirname, '..', '..', 'build');
const DEFAULT_PORT = 8198;

const CONTENT_TYPES = {
	'.html': 'text/html; charset=utf-8',
	'.js': 'application/javascript; charset=utf-8',
	'.mjs': 'application/javascript; charset=utf-8',
	'.css': 'text/css; charset=utf-8',
	'.json': 'application/json; charset=utf-8',
	'.svg': 'image/svg+xml',
	'.png': 'image/png',
	'.jpg': 'image/jpeg',
	'.jpeg': 'image/jpeg',
	'.webp': 'image/webp',
	'.ico': 'image/x-icon',
	'.woff': 'font/woff',
	'.woff2': 'font/woff2',
	'.ttf': 'font/ttf',
	'.wasm': 'application/wasm',
	'.txt': 'text/plain; charset=utf-8',
	'.map': 'application/json; charset=utf-8',
};

const PRE_AUTH_STUBS = {
	'/auth/me': { status: 401, body: '{}' },
	'/api/discover': { status: 404, body: '{}' },
	'/api/cert-hint': { status: 200, body: '{}' },
};

/** Parse and validate a loopback listening port from `rawPort`. */
export function parseLoopbackPort(rawPort = process.env.E2E_PR_PORT ?? String(DEFAULT_PORT)) {
	const port = Number(rawPort);
	if (!Number.isInteger(port) || port < 1024 || port > 65535) {
		throw new Error('E2E_PR_PORT must be a decimal port from 1024 through 65535');
	}
	return port;
}

function sendResponse(res, method, status, headers, body) {
	res.writeHead(status, headers);
	if (method === 'HEAD') {
		res.end();
		return;
	}
	res.end(body);
}

function resolveSafePath(buildRoot, decodedPathname) {
	if (decodedPathname.includes('\0') || decodedPathname.includes('\\')) {
		return null;
	}
	const segments = decodedPathname.split('/');
	if (segments.some((segment) => segment === '..')) {
		return null;
	}
	const relative = decodedPathname.replace(/^\/+/, '');
	const candidate = path.resolve(buildRoot, relative);
	const relFromRoot = path.relative(buildRoot, candidate);
	if (relFromRoot.startsWith('..') || path.isAbsolute(relFromRoot)) {
		return null;
	}
	return candidate;
}

async function readRegularFile(filePath) {
	try {
		const info = await stat(filePath);
		if (!info.isFile()) return null;
		return await readFile(filePath);
	} catch (err) {
		if (err && typeof err === 'object' && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
			return null;
		}
		throw err;
	}
}

/**
 * Create a minimal loopback static SPA server for `buildDir` with pre-auth stubs.
 */
export function createStaticSpaServer({ buildDir = DEFAULT_BUILD_DIR } = {}) {
	const buildRoot = path.resolve(buildDir);
	const fallbackHtmlPath = path.join(buildRoot, 'index.html');

	return http.createServer(async (req, res) => {
		const method = (req.method ?? 'GET').toUpperCase();
		if (method !== 'GET' && method !== 'HEAD') {
			sendResponse(res, method, 405, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Method Not Allowed');
			return;
		}

		let url;
		let decodedPathname;
		try {
			url = new URL(req.url ?? '/', 'http://127.0.0.1');
			decodedPathname = decodeURIComponent(url.pathname);
		} catch {
			sendResponse(res, method, 400, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Bad Request');
			return;
		}

		const stub = PRE_AUTH_STUBS[decodedPathname];
		if (stub) {
			sendResponse(
				res,
				method,
				stub.status,
				{
					'Content-Type': 'application/json; charset=utf-8',
					'Cache-Control': 'no-store',
				},
				stub.body,
			);
			return;
		}

		const resolved = resolveSafePath(buildRoot, decodedPathname);
		if (!resolved) {
			sendResponse(res, method, 403, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Forbidden');
			return;
		}

		try {
			const fileBytes = await readRegularFile(resolved);
			if (fileBytes !== null) {
				const ext = path.extname(resolved).toLowerCase();
				const contentType = CONTENT_TYPES[ext] ?? 'application/octet-stream';
				sendResponse(res, method, 200, { 'Content-Type': contentType }, fileBytes);
				return;
			}

			if (path.extname(decodedPathname) === '') {
				const indexBytes = await readRegularFile(fallbackHtmlPath);
				if (indexBytes !== null) {
					sendResponse(res, method, 200, { 'Content-Type': 'text/html; charset=utf-8' }, indexBytes);
					return;
				}
			}

			sendResponse(res, method, 404, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Not Found');
		} catch {
			sendResponse(res, method, 500, { 'Content-Type': 'text/plain; charset=utf-8' }, 'Internal Server Error');
		}
	});
}

/**
 * Start the static SPA server bound strictly to `127.0.0.1`.
 */
export function startStaticSpaServer({ buildDir = DEFAULT_BUILD_DIR, port = parseLoopbackPort() } = {}) {
	const server = createStaticSpaServer({ buildDir });
	return new Promise((resolve, reject) => {
		server.once('error', reject);
		server.listen(port, '127.0.0.1', () => {
			const addr = server.address();
			if (!addr || typeof addr === 'string') {
				server.close();
				reject(new Error('Expected TCP loopback address'));
				return;
			}
			const baseUrl = `http://127.0.0.1:${addr.port}`;
			const close = () =>
				new Promise((resolveClose, rejectClose) => {
					server.close((err) => (err ? rejectClose(err) : resolveClose()));
				});
			resolve({ server, port: addr.port, baseUrl, close });
		});
	});
}

const isDirectRun =
	process.argv[1] !== undefined &&
	path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
	const port = parseLoopbackPort();
	const handle = await startStaticSpaServer({ port });
	console.log(`static-spa-server listening on ${handle.baseUrl}`);

	const shutdown = () => {
		void handle.close().finally(() => process.exit(0));
	};
	process.on('SIGINT', shutdown);
	process.on('SIGTERM', shutdown);
}
