import { describe, expect, it } from 'vitest';
import {
  filterNavigationSections,
  type NavigationSection,
} from './navigation';

const sections: NavigationSection[] = [
  {
    title: 'Core',
    items: [
      { name: 'Dashboard', href: '/dashboard' },
      { name: 'Scans', href: '/scans' },
      {
        name: 'Experimental Lab',
        href: '/lab',
        maturity: 'Experimental',
        children: [{ name: 'Fuzz', href: '/lab/fuzz' }],
      },
    ],
  },
];

describe('filterNavigationSections', () => {
  it('keeps items whose name matches the query', () => {
    const filtered = filterNavigationSections(sections, 'scan');
    expect(filtered).toHaveLength(1);
    expect(filtered[0].items.map((i) => i.name)).toEqual(['Scans']);
  });

  it('hides collapsed maturity items when hideCollapsedMaturity is set', () => {
    const filtered = filterNavigationSections(sections, '', {
      hideCollapsedMaturity: true,
    });
    expect(filtered[0].items.map((i) => i.name)).toEqual(['Dashboard', 'Scans']);
  });
});
