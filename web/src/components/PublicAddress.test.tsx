import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";

function renderAt(path: string, publicUrl: string | undefined) {
  vi.stubGlobal(
    "fetch",
    vi.fn(() =>
      Promise.resolve(
        new Response(
          JSON.stringify({
            setup_required: false,
            signed_in: false,
            rp_id: "hub.example",
            public_url: publicUrl,
          }),
          { headers: { "content-type": "application/json" } },
        ),
      ),
    ),
  );
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("the hub's address", () => {
  it("links to the same page at the public address when opened elsewhere", async () => {
    renderAt("/device?code=ABCD-EFGH", "https://hub.example");
    const link = await screen.findByRole("link", { name: "https://hub.example" });
    expect(link.getAttribute("href")).toBe("https://hub.example/device?code=ABCD-EFGH");
    expect(screen.queryByRole("button", { name: /passkey/ })).toBeNull();
  });

  it.each([["the public address", window.location.origin], ["a hub that doesn't say", undefined]])(
    "offers sign-in at %s",
    async (_, publicUrl) => {
      renderAt("/sign-in", publicUrl);
      await screen.findByRole("button", { name: "Sign in with a passkey" });
    },
  );
});
