import { SvelteMap } from 'svelte/reactivity';
import { EdgeProblemError } from '$lib/edge/client';
import { notesApi, type NotesApi } from './api';
import type { Attachment, Attachments, Hits, Members, Mutation, Note, Notebook, Tree } from './types';
import { t } from '$lib/i18n';

type Write = (api: NotesApi) => Promise<Mutation>;

// One ephemeral instance per route and authenticated discovery generation.
// Every async continuation passes the same barrier, including committed retries.
export class NotesStore {
	books = $state.raw<Notebook[]>([]);
	tree = $state.raw<Tree>();
	page = $state.raw<Note>();
	files = $state.raw<Attachments>();
	members = $state.raw<Members>();
	hits = $state.raw<Hits>();
	query = $state('');
	quick = $state.raw<{ items: { pageId: string; title: string }[]; nextCursor?: string }>();
	category = $state('');
	draftQuick = $state(false);
	draftSection = $state('');
	dirty = $state(false);
	busy = $state(false);
	problem = $state('');
	notice = $state('');
	epoch = $state(0);
	retry = $state.raw<(() => void) | undefined>();
	#controller = new AbortController();
	#url?: string;
	#live = true;
	#current: () => boolean;

	constructor(current: () => boolean) {
		this.#current = current;
	}

	get blocked() {
		return this.busy || !!this.retry;
	}

	#release() {
		if (this.#url) URL.revokeObjectURL(this.#url);
		this.#url = undefined;
	}

	#clearPage() {
		this.page = undefined;
		this.files = undefined;
		this.draftQuick = false;
		this.draftSection = '';
		this.dirty = false;
		this.#release();
	}

	invalidate(refresh = true) {
		const book = this.tree?.notebook.id;
		const page = this.page?.id;
		const query = this.query;
		this.epoch++;
		this.#controller.abort();
		this.#controller = new AbortController();
		this.books = [];
		this.tree = undefined;
		this.members = undefined;
		this.quick = undefined;
		this.category = '';
		this.hits = undefined;
		this.query = '';
		this.#clearPage();
		this.retry = undefined;
		this.busy = false;
		this.problem = '';
		this.notice = '';
		if (refresh && this.#live && this.#current()) {
			this.notice = t('notes.access');
			this.load(book, page, query);
		}
	}

	dispose() {
		this.#live = false;
		this.invalidate(false);
	}

	async run(action: (api: NotesApi) => Promise<() => void>, key?: ReturnType<typeof crypto.randomUUID>) {
		if (this.blocked || !this.#live || !this.#current()) return;
		const { signal } = this.#controller;
		const epoch = this.epoch;
		this.busy = true;
		this.problem = '';
		try {
			const apply = await action(notesApi(signal, key));
			if (!signal.aborted && epoch === this.epoch && this.#current()) {
				this.busy = false;
				apply();
			}
		} catch (e) {
			if (signal.aborted || !this.#current()) return;
			this.busy = false;
			if (e instanceof EdgeProblemError) {
				if (e.status === 404 || e.status === 403 || e.status === 412) {
					const hadSelection = !!this.books.length;
					this.invalidate(false);
					this.notice = t(e.status === 412 ? 'notes.stale' : 'notes.access');
					if (hadSelection) this.load();
					else {
						this.problem = this.notice;
						const retry = () => {
							if (this.retry !== retry) return;
							this.retry = undefined;
							this.load();
						};
						this.retry = retry;
					}
					return;
				}
				if (e.status === 409) {
					this.problem = t('notes.obsolete');
					return;
				}
				if (e.status >= 300 && e.status < 500
					&& e.status !== 408 && e.status !== 429 && !e.problem.retryable) {
					this.problem = t('notes.failed');
					return;
				}
			}
			this.problem = t(key ? 'notes.unknown' : 'notes.failed');
			const retry = () => {
				if (this.retry !== retry || signal.aborted) return;
				this.retry = undefined;
				void this.run(action, key);
			};
			this.retry = retry;
		}
	}

	load(bookId?: string, pageId?: string, query = '') {
		void this.run(async api => {
			const { notebooks } = await api.books();
			const canReopen = !bookId || notebooks.some(book => book.id === bookId);
			const page = pageId && canReopen ? await api.page(pageId) : undefined;
			if (pageId && canReopen && page?.id !== pageId) throw new Error('Unexpected note page');
			const selected = page?.notebookId ?? (canReopen ? bookId : undefined) ?? notebooks[0]?.id;
			const tree = selected && notebooks.some(book => book.id === selected)
				? await api.tree(selected) : undefined;
			const files = page?.permissions.canDownloadAttachments ? await api.files(page.id) : undefined;
			const hits = query ? await api.search(query) : undefined;
			return () => {
				this.#clearPage();
				this.books = notebooks;
				this.tree = tree;
				this.members = undefined;
				// The editor only needs link status. Drop live mail fields before publishing state.
				this.page = page && {
					...page, mailRefs: page.mailRefs.map(({ id, state }) => ({ id, state }))
				};
				this.files = files;
				this.query = query;
				this.hits = hits;
			};
		});
	}

	listQuick(category: string, cursor?: string) {
		const previous = cursor ? this.quick?.items ?? [] : [];
		void this.run(async api => {
			const { items, nextCursor } = await api.quick(category, cursor);
			// Keep only navigation data, never mail previews or duplicate bodies.
			const pages = new SvelteMap(previous.map(item => [item.pageId, item] as const));
			for (const { pageId, title } of items) pages.set(pageId, { pageId, title });
			return () => {
				this.category = category;
				this.quick = { items: [...pages.values()], nextCursor };
			};
		});
	}

	newQuick() {
		this.#clearPage();
		this.draftQuick = true;
	}

	search(q: string) {
		void this.run(async api => {
			const hits = q ? await api.search(q) : undefined;
			return () => {
				this.query = q;
				this.hits = hits;
			};
		});
	}

	newPage(sectionId: string) {
		this.#clearPage();
		this.draftSection = sectionId;
	}

	manage(id: string) {
		void this.run(async api => {
			const members = await api.members(id);
			return () => { this.members = members; };
		});
	}

	write(send: Write) {
		const book = this.tree?.notebook.id;
		const page = this.page?.id;
		const draftQuick = this.draftQuick;
		const quickBook = this.page?.containerKind === 'quick_notes' ? this.page.notebookId : undefined;
		void this.run(async api => {
			const value = await send(api);
			return () => {
				this.notice = t(value.outcome === 'conflict_copy' ? 'notes.conflict' : 'notes.saved');
				this.#clearPage();
				this.members = undefined;
				this.hits = undefined;
				this.quick = undefined;
				const quickPage = value.pageId && (draftQuick ||
					(quickBook && (!value.notebookId || value.notebookId === quickBook)));
				const changedBook = value.notebookId && value.notebookId !== book;
				this.load(
					quickPage ? undefined : value.notebookId ?? book,
					value.pageId ?? (changedBook ? undefined : page),
					this.query
				);
			};
		}, crypto.randomUUID());
	}

	download(id: string, file: Attachment) {
		void this.run(async api => {
			const blob = await api.download(id, file);
			return () => {
				this.#release();
				const link = document.createElement('a');
				const url = URL.createObjectURL(blob);
				this.#url = url;
				link.href = url;
				link.download = file.filename;
				link.click();
				setTimeout(() => { if (this.#url === url) this.#release(); }, 0);
			};
		});
	}
}
