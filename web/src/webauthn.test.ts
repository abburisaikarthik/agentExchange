import { describe, expect, it } from "vitest";
import { safeNext } from "./auth";
import { creationOptions, fromBase64url, requestOptions, toBase64url } from "./webauthn";

describe("base64url", () => {
  it("round-trips every byte value without padding", () => {
    const bytes = new Uint8Array(256).map((_, i) => i);
    const text = toBase64url(bytes);
    expect(text).not.toMatch(/[+/=]/);
    expect(new Uint8Array(fromBase64url(text))).toEqual(bytes);
  });

  it("accepts padded input", () => {
    expect(new Uint8Array(fromBase64url("AQI="))).toEqual(new Uint8Array([1, 2]));
  });
});

describe("WebAuthn options", () => {
  const challenge = toBase64url(new Uint8Array([9, 8, 7]));

  it("decode the binary fields of creation options", () => {
    const options = creationOptions({
      publicKey: {
        rp: { id: "hub.test", name: "hub" },
        user: { id: toBase64url(new Uint8Array([1, 2, 3])), name: "owner", displayName: "Owner" },
        challenge,
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        excludeCredentials: [{ type: "public-key", id: toBase64url(new Uint8Array([5])) }],
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
      },
    });
    const pk = options.publicKey;
    expect(pk).toBeDefined();
    expect(new Uint8Array(pk?.challenge as ArrayBuffer)).toEqual(new Uint8Array([9, 8, 7]));
    expect(new Uint8Array(pk?.user.id as ArrayBuffer)).toEqual(new Uint8Array([1, 2, 3]));
    expect(new Uint8Array(pk?.excludeCredentials?.[0]?.id as ArrayBuffer)).toEqual(
      new Uint8Array([5]),
    );
    expect(pk?.authenticatorSelection?.residentKey).toBe("required");
  });

  it("decode request options, leaving discoverable sign-in without a list", () => {
    const pk = requestOptions({ publicKey: { challenge, rpId: "hub.test" } }).publicKey;
    expect(pk?.allowCredentials).toBeUndefined();
    expect(pk?.rpId).toBe("hub.test");
  });

  it("refuse options without publicKey", () => {
    expect(() => requestOptions({})).toThrow(/no WebAuthn options/);
  });
});

describe("safeNext", () => {
  it("keeps paths on this origin only", () => {
    expect(safeNext("/device?code=ABCD-EFGH")).toBe("/device?code=ABCD-EFGH");
    expect(safeNext(null)).toBe("/");
    expect(safeNext("https://evil.example/")).toBe("/");
    expect(safeNext("//evil.example/")).toBe("/");
    expect(safeNext("/\\evil.example/")).toBe("/");
  });
});
