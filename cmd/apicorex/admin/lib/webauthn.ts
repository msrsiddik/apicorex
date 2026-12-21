// Kept in step with Identity's console (cmd/identity/admin/lib/webauthn.ts in
// apicorex-identity): the dashboard confirms a console admin with the same
// passkeys, through Identity.
//
// Passkeys in the browser. The server sends WebAuthn options as JSON with
// binary fields in base64url (go-webauthn's encoding); the browser API wants
// ArrayBuffers, and its answer has to go back as JSON again. Newer browsers
// do both conversions themselves (PublicKeyCredential.parse*FromJSON and
// credential.toJSON()); the manual path below covers the rest.

function fromB64url(s: string): ArrayBuffer {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function toB64url(buf: ArrayBuffer | null | undefined): string | undefined {
  if (!buf) return undefined;
  const bytes = new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Whether this browser can use passkeys at all. */
export function passkeysSupported(): boolean {
  return typeof window !== "undefined" && !!window.PublicKeyCredential && !!navigator.credentials;
}

type Json = Record<string, any>;

function requestOptions(o: Json): PublicKeyCredentialRequestOptions {
  const PKC = window.PublicKeyCredential as any;
  if (typeof PKC.parseRequestOptionsFromJSON === "function") {
    return PKC.parseRequestOptionsFromJSON(o);
  }
  return {
    ...o,
    challenge: fromB64url(o.challenge),
    allowCredentials: (o.allowCredentials || []).map((c: Json) => ({ ...c, id: fromB64url(c.id) })),
  } as PublicKeyCredentialRequestOptions;
}

function creationOptions(o: Json): PublicKeyCredentialCreationOptions {
  const PKC = window.PublicKeyCredential as any;
  if (typeof PKC.parseCreationOptionsFromJSON === "function") {
    return PKC.parseCreationOptionsFromJSON(o);
  }
  return {
    ...o,
    challenge: fromB64url(o.challenge),
    user: { ...o.user, id: fromB64url(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map((c: Json) => ({ ...c, id: fromB64url(c.id) })),
  } as PublicKeyCredentialCreationOptions;
}

function credentialJSON(cred: PublicKeyCredential): Json {
  const anyCred = cred as any;
  if (typeof anyCred.toJSON === "function") return anyCred.toJSON();
  const r = cred.response as any;
  const response: Json = { clientDataJSON: toB64url(r.clientDataJSON) };
  if (r.attestationObject) {
    response.attestationObject = toB64url(r.attestationObject);
    if (typeof r.getTransports === "function") response.transports = r.getTransports();
  } else {
    response.authenticatorData = toB64url(r.authenticatorData);
    response.signature = toB64url(r.signature);
    response.userHandle = toB64url(r.userHandle);
  }
  return {
    id: cred.id,
    rawId: toB64url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: (cred as any).authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults?.() ?? {},
    response,
  };
}

/** A passkey's answer to a sign-in. `options` is the server's (with publicKey). */
export async function getPasskey(options: Json): Promise<Json> {
  const cred = (await navigator.credentials.get({
    publicKey: requestOptions(options.publicKey),
    mediation: options.mediation,
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was chosen.");
  return credentialJSON(cred);
}

/** A new passkey for the server's creation options. */
export async function createPasskey(options: Json): Promise<Json> {
  const cred = (await navigator.credentials.create({
    publicKey: creationOptions(options.publicKey),
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was made.");
  return credentialJSON(cred);
}

/** A browser's refusal, in words for a person. */
export function passkeyError(e: any): string {
  if (e?.name === "NotAllowedError") return "The passkey request was cancelled or timed out.";
  if (e?.name === "InvalidStateError") return "This device already holds one of your passkeys.";
  if (e?.name === "SecurityError") return "Passkeys are not set up for this address.";
  return e?.message || String(e);
}
