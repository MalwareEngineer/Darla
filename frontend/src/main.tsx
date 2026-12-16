import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Toaster } from "@/components/ui/sonner";
import { AuthProvider } from "@/auth/AuthProvider";
import { ApiError } from "@/lib/api";
import { App } from "./App";
import "./index.css";

// Route pages load as hashed chunks (see App.tsx).  After a redeploy, a
// tab still running the old entry asks for chunk names that no longer
// exist; reload once to pick up the new build instead of a blank page.
// The timestamp guard stops a reload loop if the chunk is truly gone.
window.addEventListener("vite:preloadError", (event) => {
  const key = "darla:chunk-reload-at";
  const last = Number(sessionStorage.getItem(key) ?? 0);
  if (Date.now() - last < 10_000) return;
  sessionStorage.setItem(key, String(Date.now()));
  event.preventDefault();
  window.location.reload();
});

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      // Retry once for network and server errors; a 4xx (not found,
      // forbidden, bad request) won't change on a second try.
      retry: (failureCount, error) =>
        !(error instanceof ApiError && error.status < 500) && failureCount < 1,
      refetchOnWindowFocus: false,
    },
  },
});

// Provider order:
//   BrowserRouter        — needed by AuthProvider (sign-in/out manipulate location)
//   AuthProvider         — owns the OIDC user; outer so QueryClient retries see fresh tokens
//   QueryClientProvider  — fetches go out with whatever Authorization header is current
//   TooltipProvider      — purely cosmetic
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <QueryClientProvider client={queryClient}>
          <TooltipProvider delay={0}>
            <App />
            <Toaster position="bottom-right" richColors />
          </TooltipProvider>
        </QueryClientProvider>
      </AuthProvider>
    </BrowserRouter>
  </StrictMode>
);
