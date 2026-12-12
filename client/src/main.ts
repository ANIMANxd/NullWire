import { mount } from 'svelte';
import App from './ui/App.svelte';
import './app.css';

const target = document.getElementById('app');
if (target === null) {
  throw new Error('missing #app element');
}

mount(App, { target });
