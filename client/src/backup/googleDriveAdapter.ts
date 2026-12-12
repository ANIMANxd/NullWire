import { concatBytes, utf8Encode } from '../crypto/bytes';
import type { BackupAdapter } from './types';

/**
 * Google Drive backup adapter using ONLY the `drive.appdata` app-data
 * folder scope (the app's files are invisible in the user's Drive UI and
 * cannot touch their other files). Auth is OAuth2 + PKCE against Google's
 * endpoints from the browser/Tauri webview; tokens live in memory only
 * (refresh token kept in memory too — full reloads re-authenticate, see
 * docs/DEPLOY.md §(c) for the Testing→Production consent gotcha).
 *
 * Every byte uploaded is already sealed by the vault worker; this
 * adapter only moves opaque blobs via Drive REST v3. Tokens and remote
 * error bodies are never logged.
 */
export const GOOGLE_DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive.appdata';
const AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const API_BASE = 'https://www.googleapis.com/drive/v3';
const UPLOAD_BASE = 'https://www.googleapis.com/upload/drive/v3';
const PKCE_KEY = 'nullwire-drive-pkce';

export const GOOGLE_DRIVE_CLIENT_ID: string =
  typeof import.meta.env.VITE_GOOGLE_DRIVE_CLIENT_ID === 'string'
    ? (import.meta.env.VITE_GOOGLE_DRIVE_CLIENT_ID as string)
    : '';

interface DriveToken {
  accessToken: string;
  expiresAtMs: number;
  refreshToken: string | null;
}

function base64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

async function sha256Base64Url(text: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', utf8Encode(text) as unknown as BufferSource);
  return base64Url(new Uint8Array(digest));
}

export class GoogleDriveAdapter implements BackupAdapter {
  private token: DriveToken | null = null;
  private fileIds = new Map<string, string>();
  private pkceMemory = new Map<string, string>();
  private readonly clientId: string;
  private readonly redirectUri: string;
  private readonly fetchFn: typeof fetch;

  constructor(options: { clientId?: string; redirectUri?: string; fetchFn?: typeof fetch } = {}) {
    this.clientId = options.clientId ?? GOOGLE_DRIVE_CLIENT_ID;
    this.redirectUri =
      options.redirectUri ??
      (typeof globalThis.location === 'object' && globalThis.location !== null
        ? `${globalThis.location.origin}/`
        : 'http://localhost/');
    this.fetchFn = options.fetchFn ?? ((...args: Parameters<typeof fetch>) => globalThis.fetch(...args));
  }

  isConfigured(): boolean {
    return this.clientId.length > 0;
  }

  isConnected(): boolean {
    return this.token !== null && this.token.expiresAtMs > Date.now();
  }

  /** Build the PKCE authorization URL; the caller navigates the top window to it. */
  async beginAuthUrl(): Promise<string> {
    if (!this.isConfigured()) {
      throw new Error('Google Drive client ID is not configured (VITE_GOOGLE_DRIVE_CLIENT_ID)');
    }
    const verifier = base64Url(randomBytes(32));
    const challenge = await sha256Base64Url(verifier);
    const stateBytes = randomBytes(16);
    const state = [...stateBytes].map((b) => b.toString(16).padStart(2, '0')).join('');
    this.storePkce(JSON.stringify({ verifier, state }));
    const params = new URLSearchParams({
      client_id: this.clientId,
      redirect_uri: this.redirectUri,
      response_type: 'code',
      scope: GOOGLE_DRIVE_SCOPE,
      access_type: 'offline',
      prompt: 'consent',
      state,
      code_challenge: challenge,
      code_challenge_method: 'S256',
    });
    return `${AUTH_URL}?${params.toString()}`;
  }

  /** Exchange an authorization `code` (from the redirect back) for tokens. */
  async completeAuth(code: string, state: string): Promise<void> {
    const stored = this.readPkce();
    let verifier: string | null = null;
    let expectedState: string | null = null;
    if (stored !== null) {
      try {
        const parsed = JSON.parse(stored) as { verifier?: unknown; state?: unknown };
        verifier = typeof parsed.verifier === 'string' ? parsed.verifier : null;
        expectedState = typeof parsed.state === 'string' ? parsed.state : null;
      } catch { /* fall through to mismatch */ }
    }
    if (verifier === null || expectedState !== state) {
      throw new Error('Google Drive authorization state mismatch');
    }
    this.storePkce(null);
    const body = new URLSearchParams({
      client_id: this.clientId,
      code,
      code_verifier: verifier,
      grant_type: 'authorization_code',
      redirect_uri: this.redirectUri,
    });
    const token = await this.tokenRequest(body);
    this.token = token;
  }

  private async tokenRequest(body: URLSearchParams): Promise<DriveToken> {
    let response: Response;
    try {
      response = await this.fetchFn(TOKEN_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
      });
    } catch {
      throw new Error('Google Drive token request failed');
    }
    if (!response.ok) throw new Error('Google Drive authorization failed');
    const json = (await response.json()) as Record<string, unknown>;
    const accessToken = json['access_token'];
    const expiresIn = json['expires_in'];
    if (typeof accessToken !== 'string' || typeof expiresIn !== 'number') {
      throw new Error('Google Drive authorization failed');
    }
    const refresh = json['refresh_token'];
    return {
      accessToken,
      expiresAtMs: Date.now() + expiresIn * 1000,
      refreshToken: typeof refresh === 'string' ? refresh : null,
    };
  }

  private storePkce(value: string | null): void {
    try {
      if (value === null) globalThis.sessionStorage?.removeItem(PKCE_KEY);
      else globalThis.sessionStorage?.setItem(PKCE_KEY, value);
    } catch {
      // fall back to memory below
    }
    if (value === null) this.pkceMemory.delete(PKCE_KEY);
    else this.pkceMemory.set(PKCE_KEY, value);
  }

  private readPkce(): string | null {
    try {
      const v = globalThis.sessionStorage?.getItem(PKCE_KEY);
      if (typeof v === 'string') return v;
    } catch { /* ignore */ }
    return this.pkceMemory.get(PKCE_KEY) ?? null;
  }

  private async ensureToken(): Promise<string> {
    if (this.token !== null && this.token.expiresAtMs > Date.now() + 30_000) {
      return this.token.accessToken;
    }
    if (this.token?.refreshToken) {
      const refreshed = await this.tokenRequest(new URLSearchParams({
        client_id: this.clientId,
        grant_type: 'refresh_token',
        refresh_token: this.token.refreshToken,
      }));
      this.token = {
        ...refreshed,
        refreshToken: refreshed.refreshToken ?? (this.token.refreshToken as string),
      };
      return this.token.accessToken;
    }
    throw new Error('Google Drive is not connected');
  }

  async init(): Promise<void> {
    if (!this.isConfigured()) {
      throw new Error('Google Drive client ID is not configured (VITE_GOOGLE_DRIVE_CLIENT_ID)');
    }
    await this.ensureToken();
  }

  private async api(path: string, init: RequestInit = {}): Promise<Response> {
    const token = await this.ensureToken();
    const headers = new Headers(init.headers ?? {});
    headers.set('Authorization', `Bearer ${token}`);
    let response: Response;
    try {
      response = await this.fetchFn(path, { ...init, headers });
    } catch (error) {
      throw new Error('Google Drive request failed', { cause: error });
    }
    if (response.status === 401) {
      this.token = null;
      throw new Error('Google Drive authorization expired — reconnect Google Drive');
    }
    return response;
  }

  async list(prefix: string): Promise<string[]> {
    const names: string[] = [];
    let pageToken: string | null = null;
    for (let page = 0; page < 10; page++) {
      const params = new URLSearchParams({
        spaces: 'appDataFolder',
        pageSize: '1000',
        fields: 'files(id,name),nextPageToken',
      });
      if (pageToken !== null) params.set('pageToken', pageToken);
      const response = await this.api(`${API_BASE}/files?${params.toString()}`);
      if (!response.ok) throw new Error('Google Drive list failed');
      const json = (await response.json()) as { files?: Array<{ id?: unknown; name?: unknown }>; nextPageToken?: unknown };
      for (const file of json.files ?? []) {
        if (typeof file.id === 'string' && typeof file.name === 'string') {
          this.fileIds.set(file.name, file.id);
          if (file.name.startsWith(prefix)) names.push(file.name);
        }
      }
      pageToken = typeof json.nextPageToken === 'string' ? json.nextPageToken : null;
      if (pageToken === null) break;
    }
    return names.sort();
  }

  private async fileIdFor(path: string): Promise<string | null> {
    const cached = this.fileIds.get(path);
    if (cached !== undefined) return cached;
    await this.list(path);
    return this.fileIds.get(path) ?? null;
  }

  async upload(path: string, bytes: Uint8Array): Promise<void> {
    const token = await this.ensureToken();
    const boundary = `nw${[...randomBytes(12)].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
    const metadata = JSON.stringify({ name: path, parents: ['appDataFolder'] });
    const head = utf8Encode(
      `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${metadata}\r\n` +
      `--${boundary}\r\nContent-Type: application/octet-stream\r\n\r\n`,
    );
    const tail = utf8Encode(`\r\n--${boundary}--\r\n`);
    const body = concatBytes(head, bytes, tail);
    let response: Response;
    try {
      response = await this.fetchFn(`${UPLOAD_BASE}/files?uploadType=multipart&spaces=appDataFolder`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': `multipart/related; boundary=${boundary}`,
        },
        body: body as BodyInit,
      });
    } catch {
      throw new Error('Google Drive upload failed');
    }
    if (response.status === 401) {
      this.token = null;
      throw new Error('Google Drive authorization expired — reconnect Google Drive');
    }
    if (!response.ok) throw new Error('Google Drive upload failed');
    try {
      const json = (await response.json()) as { id?: unknown };
      if (typeof json.id === 'string') this.fileIds.set(path, json.id);
    } catch { /* id caching is best-effort */ }
  }

  async download(path: string): Promise<Uint8Array | null> {
    const fileId = await this.fileIdFor(path);
    if (fileId === null) return null;
    const response = await this.api(`${API_BASE}/files/${encodeURIComponent(fileId)}?alt=media`);
    if (response.status === 404) return null;
    if (!response.ok) throw new Error('Google Drive download failed');
    return new Uint8Array(await response.arrayBuffer());
  }

  async remove(path: string): Promise<void> {
    const fileId = await this.fileIdFor(path);
    if (fileId === null) return;
    const response = await this.api(`${API_BASE}/files/${encodeURIComponent(fileId)}`, { method: 'DELETE' });
    if (response.status === 404) return;
    if (!response.ok) throw new Error('Google Drive delete failed');
    this.fileIds.delete(path);
  }
}
