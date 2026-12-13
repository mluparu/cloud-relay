/**
 * Cloud Relay Layer 2 Ephemeral E2EE Blob Client
 *
 * Operates strictly on raw `Uint8Array` bytes (zero DOM/Canvas/Image coupling):
 * - Upload: AES-256-GCM encrypt (fresh 32B key + 12B IV, no AAD) -> POST /api/blobs/upload-grant -> PUT ciphertext
 * - Download: expiry check -> GET ciphertext -> 403/404/410 => BlobExpiredError -> AES-256-GCM decrypt
 */

import { decryptBlob, encryptBlob } from './crypto';
import { resolveRelayUrl } from './pairing';

export const DEFAULT_MAX_CIPHERTEXT_BYTES = 10 * 1024 * 1024 + 1024;

export class BlobExpiredError extends Error {
  constructor(message = 'Ephemeral blob has expired or is no longer available.') {
    super(message);
    this.name = 'BlobExpiredError';
  }
}

export class BlobUnauthorizedError extends Error {
  constructor(message = 'Relay rejected blob upload grant (missing or invalid API key).') {
    super(message);
    this.name = 'BlobUnauthorizedError';
  }
}

export class BlobRateLimitedError extends Error {
  constructor(message = 'Blob upload rate limit or quota exceeded.') {
    super(message);
    this.name = 'BlobRateLimitedError';
  }
}

export class BlobTooLargeError extends Error {
  constructor(message = 'Blob exceeds maximum allowed size.') {
    super(message);
    this.name = 'BlobTooLargeError';
  }
}

export interface UploadGrantResponse {
  blobId: string;
  uploadUrl: string;
  downloadUrl: string;
  uploadMethod?: string;
  uploadHeaders?: Record<string, string>;
  expiresAt?: string;
  expiresAtMs?: number;
}

export interface EncryptedBlobRef {
  blobId: string;
  downloadUrl: string;
  fileKeyB64: string;
  ivB64: string;
  ciphertextBytes: number;
  expiresAtMs: number;
}

export interface BlobDownloadDescriptor {
  downloadUrl: string;
  fileKeyB64: string;
  ivB64: string;
  expiresAtMs?: number | null;
}

export type BlobUploadStage = 'encrypting' | 'requesting_grant' | 'uploading';

export interface BlobClientOptions {
  /** Default non-PII app slug sent on `/api/blobs/upload-grant`. */
  app?: string;
  /** Default API key sent in `X-Api-Key` header on `/api/blobs/upload-grant`. */
  apiKey?: string;
  fetchImpl?: typeof fetch;
  defaultMaxCiphertextBytes?: number;
}

export interface UploadEncryptedOptions {
  app?: string;
  apiKey?: string;
  ttlSeconds?: number;
  signal?: AbortSignal;
  onStage?: (stage: BlobUploadStage) => void;
}

export interface DownloadDecryptedOptions {
  signal?: AbortSignal;
  maxCiphertextBytes?: number;
  nowMs?: number;
}

export class BlobClient {
  private readonly relayBaseUrl: string;
  private readonly defaultApp?: string;
  private readonly defaultApiKey?: string;
  private readonly fetchFn: typeof fetch;
  private readonly defaultMaxCiphertextBytes: number;

  constructor(relayBaseUrl: string, options?: BlobClientOptions) {
    this.relayBaseUrl = relayBaseUrl;
    this.defaultApp = options?.app;
    this.defaultApiKey = options?.apiKey;
    const customFetch = options?.fetchImpl;
    this.fetchFn =
      customFetch && customFetch !== globalThis.fetch
        ? (input, init) => customFetch(input, init)
        : (input, init) => globalThis.fetch(input, init);
    this.defaultMaxCiphertextBytes =
      options?.defaultMaxCiphertextBytes ?? DEFAULT_MAX_CIPHERTEXT_BYTES;
  }

  public async uploadEncrypted(
    room: string,
    plaintext: Uint8Array,
    options?: UploadEncryptedOptions,
  ): Promise<EncryptedBlobRef> {
    options?.onStage?.('encrypting');
    const encrypted = await encryptBlob(plaintext);

    options?.onStage?.('requesting_grant');
    const grantUrl = resolveRelayUrl('/api/blobs/upload-grant', this.relayBaseUrl);
    const app = options?.app ?? this.defaultApp;
    const apiKey = options?.apiKey ?? this.defaultApiKey;

    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (apiKey) {
      headers['X-Api-Key'] = apiKey;
    }

    const requestBody: Record<string, unknown> = {
      room,
      contentLength: encrypted.ciphertext.byteLength,
    };
    if (app) {
      requestBody.app = app;
    }
    if (typeof options?.ttlSeconds === 'number') {
      requestBody.ttlSeconds = options.ttlSeconds;
    }

    const grantRes = await this.fetchFn(grantUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(requestBody),
      signal: options?.signal,
    });

    if (!grantRes.ok) {
      if (grantRes.status === 401) {
        throw new BlobUnauthorizedError();
      }
      if (grantRes.status === 404 || grantRes.status === 410) {
        throw new BlobExpiredError('Room is not active or has expired.');
      }
      if (grantRes.status === 429) {
        throw new BlobRateLimitedError();
      }
      throw new Error(`Upload grant failed (HTTP ${grantRes.status}).`);
    }

    const grant = (await grantRes.json()) as UploadGrantResponse;

    options?.onStage?.('uploading');
    const uploadTarget = resolveRelayUrl(grant.uploadUrl, this.relayBaseUrl);
    const uploadHeaders: Record<string, string> = {
      ...(grant.uploadHeaders ?? {}),
      'Content-Type': 'application/octet-stream',
    };

    const bodyCopy = new Uint8Array(encrypted.ciphertext.byteLength);
    bodyCopy.set(encrypted.ciphertext);

    const putRes = await this.fetchFn(uploadTarget, {
      method: grant.uploadMethod || 'PUT',
      headers: uploadHeaders,
      body: bodyCopy.buffer,
      signal: options?.signal,
    });

    if (!putRes.ok) {
      if (putRes.status === 413) {
        throw new BlobTooLargeError();
      }
      if (putRes.status === 403 || putRes.status === 410) {
        throw new BlobExpiredError('Upload grant expired before upload completed.');
      }
      throw new Error(`Encrypted blob upload failed (HTTP ${putRes.status}).`);
    }

    const expiresAtMs =
      typeof grant.expiresAtMs === 'number' && grant.expiresAtMs > 0
        ? grant.expiresAtMs
        : grant.expiresAt
          ? Date.parse(grant.expiresAt)
          : Date.now() + 7200 * 1000;

    return {
      blobId: grant.blobId,
      downloadUrl: grant.downloadUrl,
      fileKeyB64: encrypted.fileKeyB64,
      ivB64: encrypted.ivB64,
      ciphertextBytes: encrypted.ciphertext.byteLength,
      expiresAtMs,
    };
  }

  public async downloadDecrypted(
    ref: BlobDownloadDescriptor,
    options?: DownloadDecryptedOptions,
  ): Promise<Uint8Array> {
    const nowMs = options?.nowMs ?? Date.now();
    if (typeof ref.expiresAtMs === 'number' && ref.expiresAtMs > 0 && nowMs >= ref.expiresAtMs) {
      throw new BlobExpiredError();
    }

    const maxBytes = options?.maxCiphertextBytes ?? this.defaultMaxCiphertextBytes;
    const downloadTarget = resolveRelayUrl(ref.downloadUrl, this.relayBaseUrl);
    const res = await this.fetchFn(downloadTarget, {
      method: 'GET',
      signal: options?.signal,
    });

    if (res.status === 403 || res.status === 404 || res.status === 410) {
      throw new BlobExpiredError();
    }
    if (!res.ok) {
      throw new Error(`Encrypted blob download failed (HTTP ${res.status}).`);
    }

    const contentLengthHeader = res.headers?.get('content-length');
    if (contentLengthHeader) {
      const declared = Number.parseInt(contentLengthHeader, 10);
      if (Number.isFinite(declared) && declared > maxBytes) {
        throw new BlobTooLargeError();
      }
    }

    const ciphertext = new Uint8Array(await res.arrayBuffer());
    if (ciphertext.byteLength > maxBytes) {
      throw new BlobTooLargeError();
    }

    return decryptBlob(ciphertext, ref.fileKeyB64, ref.ivB64);
  }
}
