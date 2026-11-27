import { useEffect, useState } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createHashRouter, RouterProvider, type DataRouter } from "react-router";

import { routes } from "@/app/routes";
import { useUiStore } from "@/app/ui-store";
import { DEFAULT_SETTINGS, loadSettings } from "@/lib/settings";

interface AppProps {
  /** Injected by tests (memory router); the app uses a hash router. */
  router?: DataRouter;
  queryClient?: QueryClient;
}

/** Load persisted settings once at startup and push them into the UI store. */
function useBootstrapSettings() {
  const hydrate = useUiStore((s) => s.hydrate);
  useEffect(() => {
    loadSettings()
      .then(hydrate)
      .catch((err: unknown) => {
        console.error("Failed to load settings, using defaults", err);
        hydrate(DEFAULT_SETTINGS);
      });
  }, [hydrate]);
}

export function App({ router, queryClient }: AppProps) {
  // Hash routing works with Tauri's custom protocol without server rewrites.
  const [appRouter] = useState(() => router ?? createHashRouter(routes));
  const [client] = useState(() => queryClient ?? new QueryClient());

  useBootstrapSettings();

  return (
    <QueryClientProvider client={client}>
      <RouterProvider router={appRouter} />
    </QueryClientProvider>
  );
}
