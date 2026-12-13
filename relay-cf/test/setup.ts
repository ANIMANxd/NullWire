import { FakeWebSocketPair } from './fakes';

// Workers exposes WebSocketPair as a global; relay.ts looks it up at call
// time, so installing the fake here is enough for the DO logic tests.
(globalThis as { WebSocketPair?: unknown }).WebSocketPair = FakeWebSocketPair;
