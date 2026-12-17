import { mount } from 'svelte';

import DemoApp from '../ui/DemoApp.svelte';

export function mountDemo(target: HTMLElement): void {
  mount(DemoApp, { target });
}
