import { readFileSync } from 'node:fs';
import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';

import Icon, { ICON_NAMES, ICON_PATHS } from '../Icon.svelte';

describe('Icon component (AGENTS.md §8.2: self-contained, no CDN)', () => {
  it('ships a lean set covering the app surfaces', () => {
    expect(ICON_NAMES.length).toBeGreaterThanOrEqual(30);
    for (const name of ['chats', 'phone', 'lock', 'search', 'send', 'shield-check', 'qr', 'video', 'mic'] as const) {
      expect(ICON_NAMES).toContain(name);
    }
  });

  it('every path is well-formed SVG path data on a 24x24 grid', () => {
    for (const [name, d] of Object.entries(ICON_PATHS)) {
      expect(d, name).toMatch(/^[MLHVACSzmlhvacs\-0-9 .]+$/);
      expect(d.length, name).toBeGreaterThan(8);
      expect(d, name).not.toContain('NaN');
    }
  });

  it('renders an inline svg (stroke and filled variants)', () => {
    const outline = render(Icon, { props: { name: 'lock', size: 18 } });
    expect(outline.body).toContain('<svg');
    expect(outline.body).toContain('viewBox="0 0 24 24"');
    expect(outline.body).toContain(`d="${ICON_PATHS.lock}"`);
    expect(outline.body).toContain('width="18"');

    const filled = render(Icon, { props: { name: 'play', filled: true } });
    expect(filled.body).toContain('fill="currentColor"');
  });

  it('component source contains zero external URLs (no CDN/fonts)', () => {
    const source = readFileSync(new URL('../Icon.svelte', import.meta.url), 'utf8');
    expect(source).not.toMatch(/https?:\/\//);
    expect(source).not.toContain('fonts.googleapis');
    expect(source).not.toContain('cdn.tailwindcss');
    expect(source).not.toContain('Material+Symbols');
  });
});

describe('design tokens (docs/design/nullwire_design_system.md)', () => {
  const css = readFileSync(new URL('../../../app.css', import.meta.url), 'utf8');

  it('app.css registers the exact Stitch color tokens', () => {
    for (const token of [
      '--color-primary: #22C55E',
      '--color-on-primary: #090A0C',
      '--color-warning: #F59E0B',
      '--color-danger: #EF4444',
      '--color-surface: #090A0C',
      '--color-surface-elevated: #121418',
      '--color-surface-card: #191C22',
      '--color-on-surface: #F4F5F7',
      '--color-on-surface-muted: #8E95A2',
      '--color-outline: #242830',
      '--color-outline-desktop: #22262E',
      '--color-member-sky: #38BDF8',
    ]) {
      expect(css).toContain(token);
    }
  });

  it('app.css imports bundled local fonts and no external font CDN', () => {
    expect(css).toContain('@import "@fontsource-variable/inter"');
    expect(css).toContain('@import "@fontsource-variable/jetbrains-mono"');
    expect(css).not.toContain('fonts.googleapis.com');
    expect(css).not.toContain('cdn.tailwindcss.com');
  });
});
