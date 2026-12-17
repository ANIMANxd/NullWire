import { mount } from 'svelte';
import App from './ui/App.svelte';
import './app.css';
import { isDemoPath } from './demo/route';

const target = document.getElementById('app');
if (target === null) {
  throw new Error('missing #app element');
}

if (isDemoPath(window.location.pathname)) {
  // Decide demo mode before constructing ChatStore/vault/transport. The demo
  // module and its local sample media are split into a lazy chunk.
  void import('./demo/mountDemo')
    .then(({ mountDemo }) => mountDemo(target))
    .catch(() => {
      target.textContent = 'Demo Mode could not be loaded. Please refresh or open the real app.';
    });
} else {
  mount(App, { target });
}
