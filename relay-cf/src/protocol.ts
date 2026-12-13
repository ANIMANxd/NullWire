/**
 * The EXACT NullWire v1 binary wire protocol, shared verbatim with the
 * Go relay and the TypeScript client (no fork, no re-implementation):
 * frame codec + payload codecs live in client/src/protocol and are
 * pinned by protocol/vectors/frames.json golden tests against Go.
 */
export * from '../../client/src/protocol/index';
