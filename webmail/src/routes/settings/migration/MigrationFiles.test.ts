import { fireEvent, render, screen } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import { t } from '$lib/i18n';
import MigrationFiles from './MigrationFiles.svelte';

type StartHandler = (strategy: string, ics: File | null, vcf: File | null) => void;

function renderFiles(overrides: {
  source?: 'imap' | 'ews';
  disabled?: boolean;
  onStart?: StartHandler;
  onBack?: () => void;
} = {}) {
  const onStart: StartHandler = overrides.onStart ?? vi.fn();
  const onBack: () => void = overrides.onBack ?? vi.fn();
  const props = { source: overrides.source ?? 'imap', disabled: overrides.disabled ?? false, onStart, onBack };
  const view = render(MigrationFiles, props);
  return { ...view, props, onStart, onBack };
}

const smallFile = (name: string, text: string): File => new File([text], name);
const oversizedFile = (name: string): File => Object.defineProperty(smallFile(name, ''), 'size', { value: 64 * 1024 * 1024 });

describe('MigrationFiles', () => {
  it('starts plain IMAP with no optional files', async () => {
    const { onStart } = renderFiles();
    await fireEvent.click(screen.getByRole('button', { name: t('settings.migration.start') }));
    expect(onStart).toHaveBeenCalledWith('skip', null, null);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('submits selected files and the conflict strategy', async () => {
    const { onStart } = renderFiles();
    const ics = smallFile('calendar.ics', 'calendar');
    const vcf = smallFile('contacts.vcf', 'contact');
    await fireEvent.change(screen.getByLabelText(t('settings.migration.field.ics')), { target: { files: [ics] } });
    await fireEvent.change(screen.getByLabelText(t('settings.migration.field.vcf')), { target: { files: [vcf] } });
    await fireEvent.change(screen.getByLabelText(t('settings.migration.field.conflict')), { target: { value: 'overwrite' } });
    await fireEvent.click(screen.getByRole('button', { name: t('settings.migration.start') }));
    expect(onStart).toHaveBeenCalledWith('overwrite', ics, vcf);
  });

  it('submits one optional file with the chosen strategy', async () => {
    const { onStart } = renderFiles();
    const vcf = smallFile('contacts.vcf', 'contact');
    await fireEvent.change(screen.getByLabelText(t('settings.migration.field.vcf')), { target: { files: [vcf] } });
    await fireEvent.change(screen.getByLabelText(t('settings.migration.field.conflict')), { target: { value: 'rename' } });
    await fireEvent.click(screen.getByRole('button', { name: t('settings.migration.start') }));
    expect(onStart).toHaveBeenCalledWith('rename', null, vcf);
  });

  it('blocks an empty file, keeps controls usable, and focuses the input', async () => {
    const { onStart } = renderFiles();
    const icsInput = screen.getByLabelText(t('settings.migration.field.ics'));
    const vcfInput = screen.getByLabelText(t('settings.migration.field.vcf'));
    await fireEvent.change(icsInput, { target: { files: [smallFile('calendar.ics', 'calendar')] } });
    await fireEvent.change(vcfInput, { target: { files: [new File([], 'contacts.vcf')] } });
    expect(screen.getByRole('alert')).toHaveTextContent(t('settings.migration.files_empty'));
    expect(vcfInput).toHaveFocus();
    expect(icsInput).toBeEnabled();
    expect(vcfInput).toBeEnabled();
    expect(screen.getByLabelText(t('settings.migration.field.conflict'))).toBeEnabled();
    await fireEvent.click(screen.getByRole('button', { name: t('settings.migration.start') }));
    expect(onStart).not.toHaveBeenCalled();
  });

  it('blocks an oversized file, keeps controls usable, and focuses the input', async () => {
    const { onStart } = renderFiles();
    const icsInput = screen.getByLabelText(t('settings.migration.field.ics'));
    const vcfInput = screen.getByLabelText(t('settings.migration.field.vcf'));
    await fireEvent.change(icsInput, { target: { files: [oversizedFile('calendar.ics')] } });
    expect(screen.getByRole('alert')).toHaveTextContent(t('settings.migration.files_large'));
    expect(icsInput).toHaveFocus();
    expect(icsInput).toBeEnabled();
    expect(vcfInput).toBeEnabled();
    expect(screen.getByLabelText(t('settings.migration.field.conflict'))).toBeEnabled();
    await fireEvent.click(screen.getByRole('button', { name: t('settings.migration.start') }));
    expect(onStart).not.toHaveBeenCalled();
  });

  it('invokes the back gesture', async () => {
    const { onBack } = renderFiles();
    await fireEvent.click(screen.getByRole('button', { name: t('settings.migration.back') }));
    expect(onBack).toHaveBeenCalledTimes(1);
  });

  it('disables editing and actions while busy', async () => {
    const { rerender, props, onStart, onBack } = renderFiles();
    await fireEvent.change(screen.getByLabelText(t('settings.migration.field.conflict')), { target: { value: 'rename' } });
    await rerender({ ...props, disabled: true });
    expect(screen.getByLabelText(t('settings.migration.field.ics'))).toBeDisabled();
    expect(screen.getByLabelText(t('settings.migration.field.vcf'))).toBeDisabled();
    expect(screen.getByLabelText(t('settings.migration.field.conflict'))).toBeDisabled();
    expect(screen.getByRole('button', { name: t('settings.migration.starting') })).toBeDisabled();
    expect(screen.getByRole('button', { name: t('settings.migration.back') })).toBeDisabled();
    await fireEvent.click(screen.getByRole('button', { name: t('settings.migration.starting') }));
    await fireEvent.click(screen.getByRole('button', { name: t('settings.migration.back') }));
    expect(onStart).not.toHaveBeenCalled();
    expect(onBack).not.toHaveBeenCalled();
  });

  it('hides attachment affordances for EWS', async () => {
    const { rerender, props, onStart } = renderFiles();
    await rerender({ ...props, source: 'ews' });
    expect(screen.queryByLabelText(t('settings.migration.field.ics'))).not.toBeInTheDocument();
    expect(screen.queryByLabelText(t('settings.migration.field.vcf'))).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: t('settings.migration.start') }));
    expect(onStart).toHaveBeenCalledWith('skip', null, null);
  });
});
