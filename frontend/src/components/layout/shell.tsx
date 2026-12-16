import { Suspense } from "react";
import { Outlet, useLocation } from "react-router-dom";
import { Sidebar } from "./sidebar";
import { Header } from "./header";
import { RouteFallback } from "./route-fallback";
import { RouteErrorBoundary } from "./route-error-boundary";
import { useSectionTitle } from "@/hooks/use-document-title";

export function Shell() {
  const { pathname } = useLocation();
  useSectionTitle(pathname);
  return (
    <div className="flex h-screen overflow-hidden bg-background">
      <Sidebar />
      <div className="flex flex-1 flex-col overflow-hidden">
        <Header />
        <main className="flex-1 overflow-auto p-6">
          {/* Pages are lazy route chunks (see App.tsx); the boundaries
              sit here so the sidebar and header stay up while one loads
              or if one fails to. */}
          <RouteErrorBoundary resetKey={pathname}>
            <Suspense fallback={<RouteFallback />}>
              {/* Keyed by path so /kits/a -> /kits/b mounts a fresh page
                  instead of carrying over the last kit's tab, selected
                  file and form state.  Query-string changes keep it. */}
              <Outlet key={pathname} />
            </Suspense>
          </RouteErrorBoundary>
        </main>
      </div>
    </div>
  );
}
