import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createReceiptTracker } from './tracker.svelte';
import { controlReceipt, postNewJob, readReceipt, uploadFiles } from './receiptApi';
import type { LatestReceipt } from './latestReceipt';
import type { Action } from './migrationChoices';

vi.mock('./receiptApi', () => ({
  controlReceipt: vi.fn(), postNewJob: vi.fn(), readReceipt: vi.fn(), uploadFiles: vi.fn(),
}));

type Tracker = ReturnType<typeof createReceiptTracker>;
type Job = Exclude<LatestReceipt, { status: 'none' }>;
const read = vi.mocked(readReceipt);
const control = vi.mocked(controlReceipt);
const post = vi.mocked(postNewJob);
const upload = vi.mocked(uploadFiles);
const none: LatestReceipt = { projection: 'latest', status: 'none' };
const job = (status: Job['status'], id = '7'): Job => ({
  projection: 'latest', status, id, sources: ['imap'], progress: {},
});
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}
const httpError = (status: number, message = 'raw failure') =>
  Object.assign(new Error(message), { status });
async function flush() {
  for (let i = 0; i < 12; i += 1) await Promise.resolve();
}
let trackers: Tracker[] = [];
function makeTracker() {
  const onDenied = vi.fn();
  const onClearInputs = vi.fn();
  const tracker = createReceiptTracker({ onDenied, onClearInputs });
  trackers.push(tracker);
  return { tracker, onDenied, onClearInputs };
}
async function attachWith(tracker: Tracker, receipt: LatestReceipt) {
  read.mockResolvedValueOnce(receipt);
  tracker.attach();
  await flush();
}
beforeEach(() => { for (const fn of [read, control, post, upload]) fn.mockReset(); });
afterEach(() => { for (const tracker of trackers) tracker.detach(); trackers = []; vi.clearAllMocks(); });

describe('createReceiptTracker', () => {
  it('aborts and ignores late reads across detach and same-turn A-B-A', async () => {
    const { tracker } = makeTracker();
    const first = deferred<LatestReceipt>(); read.mockReturnValueOnce(first.promise).mockResolvedValueOnce(none);
    tracker.attach();
    const firstSignal = read.mock.calls[0]?.[0];
    tracker.detach(); tracker.attach();
    await flush();
    expect(firstSignal?.aborted).toBe(true);
    expect(tracker.step).toBe('setup');
    first.resolve(job('completed', '42'));
    await flush();
    expect(tracker.step).toBe('setup'); expect(tracker.job).toBeNull(); expect(tracker.createdId).toBe('');
    expect(control).not.toHaveBeenCalled(); expect(post).not.toHaveBeenCalled();
    expect(upload).not.toHaveBeenCalled();
  });
  it('ignores a late create after detach and never uploads', async () => {
    const { tracker, onClearInputs } = makeTracker();
    await attachWith(tracker, none);
    const response = deferred<string>();
    read.mockResolvedValueOnce(none); post.mockReturnValueOnce(response.promise);
    const running = tracker.start({ source_type: 'imap' }, null, null, () => true);
    await flush();
    const signal = post.mock.calls[0]?.[1];
    tracker.detach();
    expect(signal?.aborted).toBe(true);
    response.resolve('55');
    await running; await flush();
    expect(upload).not.toHaveBeenCalled(); expect(tracker.createdId).toBe('');
    expect(tracker.step).toBe('reading'); expect(onClearInputs).toHaveBeenCalled();
    expect(read).toHaveBeenCalledTimes(2);
  });
  it('ends a pending create before post when scope expires', async () => {
    const { tracker, onClearInputs } = makeTracker();
    await attachWith(tracker, none);
    const verify = deferred<LatestReceipt>();
    read.mockReturnValueOnce(verify.promise);
    const running = tracker.start({ source_type: 'imap' }, null, null, () => true);
    await flush();
    const signal = read.mock.calls[1]?.[0];
    tracker.detach();
    expect(signal?.aborted).toBe(true);
    verify.resolve(none);
    await running; await flush();
    expect(post).not.toHaveBeenCalled(); expect(onClearInputs).toHaveBeenCalled();
    expect(tracker.job).toBeNull();
  });
  it('keeps the receipt and locks duplicate starts when upload is interrupted', async () => {
    const { tracker, onClearInputs } = makeTracker();
    await attachWith(tracker, none);
    read.mockResolvedValueOnce(none); post.mockResolvedValueOnce('55');
    const pendingUpload = deferred<void>();
    upload.mockReturnValueOnce(pendingUpload.promise);
    const body = { source_type: 'imap|ics' };
    const file = new File(['ics'], 'calendar.ics', { type: 'text/calendar' });
    const running = tracker.start(body, file, null, () => true);
    await flush();
    expect(tracker.createdId).toBe('55');
    expect(tracker.job).toMatchObject({ id: '55', status: 'pending' });
    expect(tracker.busy).toBe(true);
    await tracker.start(body, file, null, () => true);
    expect(post).toHaveBeenCalledTimes(1); expect(upload).toHaveBeenCalledTimes(1);
    read.mockResolvedValue(job('pending', '55'));
    pendingUpload.reject(httpError(503));
    await running; await flush();
    expect(tracker.step).toBe('job'); expect(tracker.createdId).toBe('55');
    expect(tracker.job?.id).toBe('55');
    expect(tracker.uploadIssue).toBe(true); expect(tracker.busy).toBe(false);
    expect(onClearInputs).toHaveBeenCalled(); expect(tracker.notice).not.toContain('raw failure');
  });
  it('locks starts after an ambiguous 500 until a fresh status read', async () => {
    const { tracker, onClearInputs } = makeTracker();
    await attachWith(tracker, none);
    read.mockResolvedValueOnce(none); post.mockRejectedValueOnce(httpError(500));
    const body = { source_type: 'imap' };
    await tracker.start(body, null, null, () => true);
    expect(post).toHaveBeenCalledTimes(1); expect(tracker.step).toBe('blocked');
    expect(tracker.notice).not.toBe(''); expect(onClearInputs).toHaveBeenCalled();
    read.mockResolvedValue(job('pending', '9'));
    await tracker.start(body, null, null, () => true);
    expect(post).toHaveBeenCalledTimes(1);
    await tracker.check();
    expect(tracker.step).toBe('job'); expect(tracker.job?.id).toBe('9');
  });
  it.each<[Action, Job['status'], Job['status'], string]>([
    ['pause', 'fetching', 'fetching', '8'],
    ['resume', 'paused', 'paused', '8'],
    ['cancel', 'fetching', 'fetching', '8'],
  ])('vetoes %s when the fresh status mismatches', async (action, initial, fresh, freshId) => {
    const { tracker } = makeTracker();
    await attachWith(tracker, job(initial, '7'));
    read.mockResolvedValueOnce(job(fresh, freshId));
    await tracker.control(action);
    expect(control).not.toHaveBeenCalled(); expect(tracker.stale).toBe(true);
  });
  it.each<[Action, Job['status'], Job['status']]>([
    ['pause', 'fetching', 'importing'],
    ['cancel', 'fetching', 'importing'],
    ['cancel', 'pending', 'testing'],
    ['cancel', 'importing', 'paused'],
  ])('does not interpret %s while advancing from %s to %s as a confirmed operation', async (action, initial, advanced) => {
    const { tracker } = makeTracker();
    await attachWith(tracker, job(initial));
    read.mockResolvedValueOnce(job(initial)).mockResolvedValueOnce(job(advanced));
    control.mockResolvedValueOnce(undefined);
    await tracker.control(action);
    expect(tracker.stale).toBe(true);
    expect(tracker.notice).toBe('settings.migration_receipt.track_unconfirmed');
    expect(tracker.job).toMatchObject({ id: '7', status: initial });
    await tracker.control('cancel');
    expect(control).toHaveBeenCalledTimes(1);
    expect(read).toHaveBeenCalledTimes(3);
    read.mockResolvedValueOnce(job(advanced));
    await tracker.check();
    expect(tracker.stale).toBe(false);
    expect(tracker.job?.status).toBe(advanced);
    expect(control).toHaveBeenCalledTimes(1);
  });

  it.each(['before', 'after'])('returns to setup on the first deliberate absent read %s a control', async (when) => {
    const { tracker } = makeTracker();
    await attachWith(tracker, job('fetching'));
    if (when === 'after') read.mockResolvedValueOnce(job('fetching'));
    read.mockResolvedValueOnce(none).mockResolvedValueOnce(none);
    control.mockResolvedValueOnce(undefined);
    await tracker.control('pause');
    expect(tracker.step).toBe('blocked');
    expect(tracker.stale).toBe(true);
    expect(control).toHaveBeenCalledTimes(when === 'after' ? 1 : 0);
    expect(tracker.job).toMatchObject({ id: '7', status: 'fetching' });
    await tracker.check();
    expect(tracker.step).toBe('setup');
    expect(tracker.job).toBeNull();
    expect(post).not.toHaveBeenCalled();
  });

  it.each<[Action, Job['status'], Job['status']]>([
    ['pause', 'fetching', 'completed'],
    ['resume', 'paused', 'importing'],
    ['cancel', 'testing', 'cancelled'],
    ['cancel', 'importing', 'failed'],
  ])('displays a current %s result from %s to %s without another write', async (action, initial, finalStatus) => {
    const { tracker } = makeTracker();
    await attachWith(tracker, job(initial));
    read.mockResolvedValueOnce(job(initial)).mockResolvedValueOnce(job(finalStatus));
    control.mockResolvedValueOnce(undefined);
    await tracker.control(action);
    expect(tracker.job?.status).toBe(finalStatus);
    expect(tracker.step).toBe('job');
    expect(tracker.stale).toBe(false);
    expect(control).toHaveBeenCalledTimes(1);
  });

  it('waits for an authoritative status after a control acknowledgement', async () => {
    const { tracker } = makeTracker();
    await attachWith(tracker, job('fetching', '7'));
    const afterAck = deferred<LatestReceipt>();
    read.mockResolvedValueOnce(job('fetching', '7')).mockReturnValueOnce(afterAck.promise);
    control.mockResolvedValueOnce(undefined);
    const running = tracker.control('pause');
    await flush();
    expect(control).toHaveBeenCalledTimes(1); expect(control.mock.calls[0]?.[0]).toBe('pause');
    expect(read).toHaveBeenCalledTimes(3);
    expect(tracker.job?.status).toBe('fetching'); expect(tracker.busy).toBe(true);
    afterAck.resolve(job('paused', '7'));
    await running;
    expect(tracker.job?.status).toBe('paused'); expect(tracker.busy).toBe(false);
  });
  it('blocks repeated gestures and locks an unchanged acknowledgement', async () => {
    const { tracker } = makeTracker();
    await attachWith(tracker, job('fetching', '7'));
    const ack = deferred<void>();
    read.mockResolvedValueOnce(job('fetching', '7')).mockResolvedValueOnce(job('fetching', '7'));
    control.mockReturnValueOnce(ack.promise);
    const first = tracker.control('pause');
    await flush();
    await tracker.control('pause');
    expect(read).toHaveBeenCalledTimes(2); expect(control).toHaveBeenCalledTimes(1);
    ack.resolve(undefined);
    await first; await flush();
    expect(read).toHaveBeenCalledTimes(3);
    expect(tracker.job?.status).toBe('fetching'); expect(tracker.stale).toBe(true);
    await tracker.control('pause');
    expect(read).toHaveBeenCalledTimes(3); expect(control).toHaveBeenCalledTimes(1);
  });
  it('ignores a stale refresh after unmount', async () => {
    const { tracker } = makeTracker();
    await attachWith(tracker, job('fetching', '7'));
    const refresh = deferred<LatestReceipt>();
    read.mockReturnValueOnce(refresh.promise);
    const checking = tracker.check();
    await flush();
    const signal = read.mock.calls[1]?.[0];
    tracker.detach();
    expect(signal?.aborted).toBe(true);
    refresh.resolve(job('completed', '7'));
    await checking; await flush();
    expect(read).toHaveBeenCalledTimes(2);
    expect(tracker.job).toBeNull(); expect(tracker.step).toBe('reading');
  });
  it('requires a fresh verified terminal status before another run', async () => {
    const { tracker } = makeTracker();
    await attachWith(tracker, job('completed', '42'));
    read.mockResolvedValueOnce(job('completed', '42'));
    await tracker.another();
    expect(read).toHaveBeenCalledTimes(2); expect(tracker.step).toBe('setup');
    expect(tracker.job).toBeNull(); expect(post).not.toHaveBeenCalled();
  });
  it.each([401, 403])('clears and denies on %i without raw notice text', async (status) => {
    const { tracker, onDenied, onClearInputs } = makeTracker();
    await attachWith(tracker, job('fetching', '7'));
    read.mockRejectedValueOnce(httpError(status, 'raw denial'));
    await tracker.control('pause');
    expect(onDenied).toHaveBeenCalledTimes(1); expect(onClearInputs).toHaveBeenCalled();
    expect(control).not.toHaveBeenCalled();
    expect(tracker.job).toBeNull(); expect(tracker.step).not.toBe('job');
    expect(tracker.notice).not.toContain('raw denial');
  });
  it('keeps the created id and upload warning through later status failures', async () => {
    const { tracker } = makeTracker();
    await attachWith(tracker, none);
    read.mockResolvedValueOnce(none);
    post.mockResolvedValueOnce('55');
    const pendingUpload = deferred<void>();
    upload.mockReturnValueOnce(pendingUpload.promise);
    const file = new File(['ics'], 'calendar.ics', { type: 'text/calendar' });
    const running = tracker.start({ source_type: 'imap|ics' }, file, null, () => true);
    await flush();
    read.mockResolvedValueOnce(job('pending', '55'));
    pendingUpload.reject(httpError(503, 'raw upload failure'));
    await running; await flush();
    expect(tracker.createdId).toBe('55');
    expect(tracker.uploadIssue).toBe(true);
    expect(tracker.job).toMatchObject({ id: '55', status: 'pending' });
    expect(tracker.notice).not.toContain('raw upload failure');
    read.mockRejectedValueOnce(httpError(500, 'raw status failure'));
    await tracker.check();
    expect(tracker.step).toBe('blocked'); expect(tracker.stale).toBe(true);
    expect(tracker.createdId).toBe('55'); expect(tracker.uploadIssue).toBe(true);
    expect(tracker.job).toMatchObject({ id: '55', status: 'pending' });
    expect(tracker.notice).not.toContain('raw status failure');
  });
  it.each<[string, LatestReceipt]>([
    ['none after upload', none],
    ['a different job after upload', job('completed', '99')],
  ])('keeps the earlier created id and upload warning when the post-upload read is %s', async (_label, fresh) => {
    const { tracker } = makeTracker();
    await attachWith(tracker, none);
    read.mockResolvedValueOnce(none).mockResolvedValueOnce(fresh);
    post.mockResolvedValueOnce('55');
    upload.mockRejectedValueOnce(httpError(503, 'raw upload failure'));
    const file = new File(['ics'], 'calendar.ics', { type: 'text/calendar' });
    await tracker.start({ source_type: 'imap|ics' }, file, null, () => true);
    expect(post).toHaveBeenCalledTimes(1);
    expect(tracker.createdId).toBe('55');
    expect(tracker.uploadIssue).toBe(true);
    expect(tracker.step).toBe('blocked'); expect(tracker.stale).toBe(true);
    expect(tracker.job).toMatchObject({ id: '55', status: 'pending' });
    expect(tracker.notice).not.toBe('');
    expect(tracker.notice).not.toContain('raw upload failure');
    read.mockResolvedValueOnce(fresh);
    await tracker.check();
    expect(tracker.createdId).toBe('55');
    expect(tracker.uploadIssue).toBe(true);
    expect(tracker.step).toBe('blocked');
    read.mockResolvedValueOnce(job('completed', '55'));
    await tracker.check();
    expect(tracker.job?.id).toBe('55');
    expect(tracker.uploadIssue).toBe(true);
    await tracker.start({ source_type: 'imap|ics' }, file, null, () => true);
    expect(post).toHaveBeenCalledTimes(1);
  });
  it.each([job('completed', '42'), none])('never uploads to a reused terminal ID after a $status read', async latest => {
    const { tracker } = makeTracker();
    const previous = job('completed', '42');
    await attachWith(tracker, previous);
    read.mockResolvedValue(latest);
    await tracker.another();
    post.mockResolvedValueOnce('42');
    const file = new File(['ics'], 'calendar.ics', { type: 'text/calendar' });
    await tracker.start({ source_type: 'imap|ics' }, file, null, () => true);
    expect(post).toHaveBeenCalledTimes(1);
    expect(upload).not.toHaveBeenCalled();
    expect(tracker.step).toBe('blocked');
    expect(tracker.stale).toBe(true);
    expect(tracker.notice).toBe('settings.migration_receipt.track_create_unknown');
    expect(tracker.createdId).toBe('');
    expect(tracker.job).toBeNull();
    read.mockResolvedValueOnce(previous);
    await tracker.check();
    expect(tracker.notice).toBe('settings.migration_receipt.track_previous');
    expect(tracker.job).toEqual(previous);
  });
  it('ignores a stale previous terminal response after fresh setup and a new create', async () => {
    const { tracker } = makeTracker();
    await attachWith(tracker, job('completed', '42'));
    read.mockResolvedValue(job('completed', '42'));
    await tracker.another();
    expect(tracker.step).toBe('setup'); expect(tracker.job).toBeNull(); expect(tracker.createdId).toBe('');
    post.mockResolvedValueOnce('55');
    await tracker.start({ source_type: 'imap' }, null, null, () => true);
    expect(post).toHaveBeenCalledTimes(1);
    expect(tracker.createdId).toBe('55'); expect(tracker.step).toBe('blocked');
    expect(tracker.stale).toBe(true); expect(tracker.job).toMatchObject({ id: '55', status: 'pending' });
    expect(tracker.job?.id).not.toBe('42');
    await tracker.check();
    expect(tracker.job?.id).toBe('55');
    expect(tracker.step).toBe('blocked');
    expect(tracker.stale).toBe(true);
    await tracker.start({ source_type: 'imap' }, null, null, () => true);
    expect(post).toHaveBeenCalledTimes(1);
  });
  it('surfaces the previous terminal receipt after an ambiguous create without adopting it', async () => {
    const { tracker } = makeTracker();
    await attachWith(tracker, job('completed', '42'));
    read.mockResolvedValue(job('completed', '42'));
    await tracker.another();
    expect(tracker.step).toBe('setup');
    post.mockRejectedValueOnce(httpError(500));
    await tracker.start({ source_type: 'imap' }, null, null, () => true);
    expect(post).toHaveBeenCalledTimes(1);
    expect(tracker.step).toBe('blocked');
    expect(tracker.job).toBeNull();
    expect(tracker.createdId).toBe('');
    expect(tracker.notice).not.toBe('settings.migration_receipt.track_previous');
    await tracker.check();
    expect(tracker.step).toBe('job');
    expect(tracker.job).toMatchObject({ id: '42', status: 'completed' });
    expect(tracker.notice).toBe('settings.migration_receipt.track_previous');
    expect(tracker.createdId).toBe('');
    expect(post).toHaveBeenCalledTimes(1);
    const readsBeforeAnother = read.mock.calls.length;
    await tracker.another();
    expect(read.mock.calls.length).toBe(readsBeforeAnother + 1);
    expect(tracker.step).toBe('setup');
    expect(tracker.job).toBeNull();
    expect(tracker.createdId).toBe('');
    expect(post).toHaveBeenCalledTimes(1);
  });
  it.each<[string, Error]>([
    ['unknown 500', httpError(500, 'raw server failure')],
    ['lost response', new Error('raw transport failure')],
  ])('locks create on %s without raw notice or automatic retry', async (_label, failure) => {
    const { tracker, onClearInputs } = makeTracker();
    await attachWith(tracker, none);
    read.mockResolvedValueOnce(none);
    post.mockRejectedValueOnce(failure);
    await tracker.start({ source_type: 'imap' }, null, null, () => true);
    expect(post).toHaveBeenCalledTimes(1);
    expect(tracker.step).toBe('blocked'); expect(tracker.stale).toBe(true);
    expect(tracker.createdId).toBe(''); expect(tracker.job).toBeNull();
    expect(tracker.notice).not.toBe(''); expect(tracker.notice).not.toContain('raw');
    expect(onClearInputs).toHaveBeenCalled();
    await tracker.start({ source_type: 'imap' }, null, null, () => true);
    expect(post).toHaveBeenCalledTimes(1);
    read.mockResolvedValue(job('pending', '9'));
    await tracker.check();
    expect(tracker.step).toBe('job'); expect(tracker.job?.id).toBe('9');
  });
  it.each<[string, LatestReceipt]>([
    ['none', none],
    ['a different job', job('paused', '8')],
  ])('locks an acknowledged control when the follow-up read is %s', async (_label, after) => {
    const { tracker } = makeTracker();
    await attachWith(tracker, job('fetching', '7'));
    read.mockResolvedValueOnce(job('fetching', '7')).mockResolvedValueOnce(after);
    control.mockResolvedValueOnce(undefined);
    await tracker.control('pause');
    expect(control).toHaveBeenCalledTimes(1);
    expect(control.mock.calls[0]?.[0]).toBe('pause');
    expect(read).toHaveBeenCalledTimes(3);
    expect(tracker.step).toBe('blocked'); expect(tracker.stale).toBe(true); expect(tracker.busy).toBe(false);
    expect(tracker.job).toMatchObject({ id: '7', status: 'fetching' });
    expect(tracker.notice).not.toBe('');
    await tracker.control('pause');
    expect(control).toHaveBeenCalledTimes(1);
  });
});
