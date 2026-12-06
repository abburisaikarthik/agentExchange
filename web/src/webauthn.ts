// The hub sends WebAuthn options as JSON (base64url for binary fields) and
// takes the browser's credential back as JSON. This converts both ways by
// hand, so it works in browsers without `parseCreationOptionsFromJSON`.

type Json = Record<string, unknown>;

export function toBase64url(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64url(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function publicKey(options: unknown): Json {
  const pk = (options as { publicKey?: unknown } | null)?.publicKey;
  if (!pk || typeof pk !== "object") throw new Error("the hub sent no WebAuthn options");
  return pk as Json;
}

function descriptors(list: unknown): PublicKeyCredentialDescriptor[] | undefined {
  if (!Array.isArray(list)) return undefined;
  return list.map((d: { id: string; type?: string; transports?: AuthenticatorTransport[] }) => ({
    type: "public-key",
    id: fromBase64url(d.id),
    ...(d.transports ? { transports: d.transports } : {}),
  }));
}

/** `navigator.credentials.create()` options from the hub's JSON. */
export function creationOptions(options: unknown): CredentialCreationOptions {
  const pk = publicKey(options);
  const user = pk.user as { id: string; name: string; displayName: string };
  return {
    publicKey: {
      ...(pk as unknown as PublicKeyCredentialCreationOptions),
      challenge: fromBase64url(pk.challenge as string),
      user: { ...user, id: fromBase64url(user.id) },
      excludeCredentials: descriptors(pk.excludeCredentials) ?? [],
    },
  };
}

/** `navigator.credentials.get()` options from the hub's JSON. */
export function requestOptions(options: unknown): CredentialRequestOptions {
  const pk = publicKey(options);
  const allow = descriptors(pk.allowCredentials);
  return {
    publicKey: {
      ...(pk as unknown as PublicKeyCredentialRequestOptions),
      challenge: fromBase64url(pk.challenge as string),
      ...(allow ? { allowCredentials: allow } : {}),
    },
  };
}

const TRANSPORTS = new Set(["usb", "nfc", "ble", "internal", "hybrid"]);

/** A new credential as the JSON the hub expects. */
export function registrationJson(cred: PublicKeyCredential): Json {
  const response = cred.response as AuthenticatorAttestationResponse;
  const transports =
    typeof response.getTransports === "function"
      ? response.getTransports().filter((t) => TRANSPORTS.has(t))
      : [];
  return {
    id: cred.id,
    rawId: toBase64url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: toBase64url(response.clientDataJSON),
      attestationObject: toBase64url(response.attestationObject),
      transports,
    },
    clientExtensionResults: cred.getClientExtensionResults(),
  };
}

/** An assertion as the JSON the hub expects. */
export function assertionJson(cred: PublicKeyCredential): Json {
  const response = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: toBase64url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: toBase64url(response.clientDataJSON),
      authenticatorData: toBase64url(response.authenticatorData),
      signature: toBase64url(response.signature),
      userHandle: response.userHandle ? toBase64url(response.userHandle) : null,
    },
    clientExtensionResults: cred.getClientExtensionResults(),
  };
}

export function passkeysSupported(): boolean {
  return typeof window !== "undefined" && typeof window.PublicKeyCredential === "function";
}

/** Create a passkey from the hub's options; returns the hub's JSON form. */
export async function createPasskey(options: unknown): Promise<Json> {
  const cred = await navigator.credentials.create(creationOptions(options));
  if (!(cred instanceof PublicKeyCredential)) throw new Error("no passkey was created");
  return registrationJson(cred);
}

/** Assert with a passkey from the hub's options; returns the hub's JSON form. */
export async function getAssertion(options: unknown): Promise<Json> {
  const cred = await navigator.credentials.get(requestOptions(options));
  if (!(cred instanceof PublicKeyCredential)) throw new Error("no passkey was used");
  return assertionJson(cred);
}
