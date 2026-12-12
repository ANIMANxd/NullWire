/**
 * NullWire service worker (Prompt 08, vite-plugin-pwa `injectManifest`).
 *
 * Two jobs:
 *  1. Offline app shell: precache the built assets (the manifest below is
 *     replaced at build time with `self.__WB_MANIFEST`) and serve the
 *     cached index.html for navigations.
 *  2. Metadata-free Web Push wakes: EVERY push — whatever arrived, or
 *     nothing at all — displays the same visible notification. This is
 *     load-bearing on iOS Safari 16.4+: silent pushes get the Web Push
 *     permission revoked. The payload (always the generic `{"t":"wake"}`)
 *     is deliberately never read here, so no sender/chat/message data can
 *     leak into a notification even if a future server bug sent some.
 *
 * Clicking the notification focuses an existing app window (navigating it
 * to `/` first, which reboots the app and reconnects the WebSocket so the
 * RAM mailbox queue decrypts immediately) or opens `/` when none exists.
 *
 * The structural scope typing below keeps this file type-checkable under
 * the app's DOM-lib tsconfig without pulling in the WebWorker lib; at
 * runtime `globalThis` is the ServiceWorkerGlobalScope.
 */

import { clientsClaim } from 'workbox-core';
import {
  cleanupOutdatedCaches,
  createHandlerBoundToURL,
  precacheAndRoute,
  type PrecacheEntry,
} from 'workbox-precaching';
import { NavigationRoute, registerRoute } from 'workbox-routing';

interface WakeNotificationOptions {
  body?: string;
  tag?: string;
  renotify?: boolean;
}

interface ExtendableEventLike {
  waitUntil(promise: Promise<unknown>): void;
}

interface NotificationEventLike extends ExtendableEventLike {
  notification: { close(): void };
}

interface WindowClientLike {
  focus(): Promise<unknown>;
  navigate?(url: string): Promise<unknown>;
}

interface ServiceWorkerScopeLike {
  __WB_MANIFEST: Array<PrecacheEntry | string>;
  skipWaiting(): Promise<boolean>;
  registration: {
    showNotification(title: string, options?: WakeNotificationOptions): Promise<void>;
  };
  clients: {
    matchAll(options?: { type?: string; includeUncontrolled?: boolean }): Promise<WindowClientLike[]>;
    openWindow(url: string): Promise<unknown>;
  };
  addEventListener(type: string, listener: (event: never) => void): void;
}

declare global {
  interface Window {
    // Injected by vite-plugin-pwa/workbox at build time (see below).
    __WB_MANIFEST: Array<PrecacheEntry | string>;
  }
}

// The structural view of the worker global for everything except the
// precache injection, which must reference the real global `self`.
const swSelf = globalThis as unknown as ServiceWorkerScopeLike;

// --- offline app shell -----------------------------------------------------

// NOTE: this must stay the literal `self.__WB_MANIFEST`: the build-time
// injection replaces that token in the compiled worker with the manifest.
precacheAndRoute(self.__WB_MANIFEST);
cleanupOutdatedCaches();
registerRoute(new NavigationRoute(createHandlerBoundToURL('/index.html')));

// autoUpdate lifecycle for injectManifest builds.
void swSelf.skipWaiting();
clientsClaim();

// --- Web Push wake-ups -----------------------------------------------------

swSelf.addEventListener('push', (event: ExtendableEventLike) => {
  // Always show a visible notification — never a silent push (Safari
  // revokes permission for silent pushes) — and never derive the text
  // from the payload, which must stay metadata-free by construction.
  event.waitUntil(
    swSelf.registration.showNotification('NullWire', { body: 'New encrypted message', tag: 'nullwire-msg', renotify: true }),
  );
});

swSelf.addEventListener('notificationclick', (event: NotificationEventLike) => {
  event.notification.close();
  event.waitUntil(
    (async (): Promise<unknown> => {
      const windowClients = await swSelf.clients.matchAll({
        type: 'window',
        includeUncontrolled: true,
      });
      for (const client of windowClients) {
        if (typeof client.focus === 'function') {
          try {
            await client.navigate?.('/');
          } catch {
            // A cross-origin/unloadable client: focusing it is enough.
          }
          return client.focus();
        }
      }
      return swSelf.clients.openWindow('/');
    })(),
  );
});
