import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Link, Route, Routes } from "react-router";
import { ApiError } from "./api/client";
import { ReauthProvider, STATUS_KEY } from "./auth";
import { Layout } from "./components/Layout";
import { AtPublicAddress } from "./components/PublicAddress";
import { Agents } from "./pages/Agents";
import { Device } from "./pages/Device";
import { Home } from "./pages/Home";
import { Review } from "./pages/Review";
import { Security } from "./pages/Security";
import { Setup } from "./pages/Setup";
import { SignIn } from "./pages/SignIn";
import { Spaces } from "./pages/Spaces";
import { Tokens } from "./pages/Tokens";
import { Webhooks } from "./pages/Webhooks";

export function makeQueryClient(): QueryClient {
  // A 401 means the session ended: recheck the status, and the signed-in
  // pages send the owner to sign in again.
  const onError = (e: unknown) => {
    if (e instanceof ApiError && e.status === 401) {
      void client.invalidateQueries({ queryKey: STATUS_KEY });
    }
  };
  const client: QueryClient = new QueryClient({
    queryCache: new QueryCache({ onError }),
    mutationCache: new MutationCache({ onError }),
    defaultOptions: {
      queries: {
        retry: (count, e) => !(e instanceof ApiError && e.status >= 400 && e.status < 500) && count < 2,
        refetchOnWindowFocus: true,
      },
    },
  });
  return client;
}

function NotFound() {
  return (
    <main className="narrow">
      <h1>Not found</h1>
      <p>
        <Link to="/">Back to the overview</Link>
      </p>
    </main>
  );
}

export function AppRoutes() {
  return (
    <ReauthProvider>
      <AtPublicAddress>
        <Routes>
          <Route path="/setup" element={<Setup />} />
          <Route path="/sign-in" element={<SignIn />} />
          <Route element={<Layout />}>
            <Route index element={<Home />} />
            <Route path="review" element={<Review />} />
            <Route path="agents" element={<Agents />} />
            <Route path="spaces" element={<Spaces />} />
            <Route path="webhooks" element={<Webhooks />} />
            <Route path="tokens" element={<Tokens />} />
            <Route path="security" element={<Security />} />
            <Route path="device" element={<Device />} />
          </Route>
          <Route path="*" element={<NotFound />} />
        </Routes>
      </AtPublicAddress>
    </ReauthProvider>
  );
}

export function App({ client }: { client: QueryClient }) {
  return (
    <QueryClientProvider client={client}>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </QueryClientProvider>
  );
}
