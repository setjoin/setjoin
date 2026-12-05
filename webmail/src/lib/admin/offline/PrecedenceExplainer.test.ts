import { describe, it, expect } from 'vitest';
import { render } from '@testing-library/svelte';
import PrecedenceExplainer from './PrecedenceExplainer.svelte';

describe('PrecedenceExplainer', () => {
  it('explains user, group, and global policy order and the actual device requirements', () => {
    const { getByText, queryByText } = render(PrecedenceExplainer);
    for (const label of ['User', 'Group', 'Global', 'Policy enabled', 'User opted-in', 'Approval when required']) {
      expect(getByText(label, { exact: true })).toBeVisible();
    }
    expect(queryByText('Org master')).toBeNull();
  });
});
