import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "./api/client";
import { ReauthProvider, useFresh } from "./auth";

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function Minter({ action }: { action: () => Promise<string> }) {
  const fresh = useFresh();
  const [result, setResult] = useState("");
  return (
    <>
      <button
        type="button"
        onClick={() => {
          fresh(action).then(setResult, (e: unknown) => {
            setResult(`error: ${String(e)}`);
          });
        }}
      >
        Mint
      </button>
      <output>{result}</output>
    </>
  );
}

function renderMinter(action: () => Promise<string>) {
  const client = new QueryClient();
  render(
    <QueryClientProvider client={client}>
      <ReauthProvider>
        <Minter action={action} />
      </ReauthProvider>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("re-authentication", () => {
  it("asks for the passkey on reauth_required and runs the action again", async () => {
    const paths: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((req: Request) => {
        paths.push(new URL(req.url).pathname);
        if (req.url.endsWith("/reauth/start")) {
          return Promise.resolve(
            json({
              challenge_id: "22222222-2222-4222-8222-222222222222",
              options: { publicKey: { challenge: "AQID", rpId: "localhost" } },
            }),
          );
        }
        return Promise.resolve(json({ fresh_until: "2026-12-06T10:05:00Z" }));
      }),
    );
    // jsdom has no WebAuthn: a stand-in credential class and authenticator.
    class FakeCredential {
      readonly type = "public-key";
    }
    vi.stubGlobal("PublicKeyCredential", FakeCredential);
    const cred = Object.create(FakeCredential.prototype) as PublicKeyCredential;
    const bytes = new Uint8Array([1]).buffer;
    Object.defineProperties(cred, {
      id: { value: "AQ" },
      rawId: { value: bytes },
      type: { value: "public-key" },
      response: {
        value: { clientDataJSON: bytes, authenticatorData: bytes, signature: bytes, userHandle: null },
      },
      getClientExtensionResults: { value: () => ({}) },
    });
    Object.defineProperty(navigator, "credentials", {
      configurable: true,
      value: { get: vi.fn(() => Promise.resolve(cred)) },
    });

    let calls = 0;
    renderMinter(() => {
      calls += 1;
      return calls === 1
        ? Promise.reject(new ApiError(403, "reauth_required", "re-authenticate"))
        : Promise.resolve("minted");
    });
    await userEvent.click(screen.getByRole("button", { name: "Mint" }));
    await userEvent.click(await screen.findByRole("button", { name: "Use passkey" }));
    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("minted");
    });
    expect(calls).toBe(2);
    expect(paths).toEqual(["/v1/auth/reauth/start", "/v1/auth/reauth/finish"]);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("gives up when the owner cancels", async () => {
    renderMinter(() => Promise.reject(new ApiError(403, "reauth_required", "re-authenticate")));
    await userEvent.click(screen.getByRole("button", { name: "Mint" }));
    await userEvent.click(await screen.findByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("Cancelled");
    });
  });

  it("passes other errors through", async () => {
    renderMinter(() => Promise.reject(new ApiError(404, "not_found", "gone")));
    await userEvent.click(screen.getByRole("button", { name: "Mint" }));
    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent("gone");
    });
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});
