import { lazy, type ComponentType } from "react";
import { Routes, Route } from "react-router-dom";
import { Shell } from "@/components/layout/shell";
import { AuthCallback } from "@/auth/Callback";
import { AuthGate } from "@/auth/AuthGate";
import { UnauthorizedPage } from "@/pages/unauthorized";

// Route pages are code-split: each one is its own chunk, fetched the
// first time its route renders, so the entry bundle doesn't carry
// recharts, CodeMirror or the diff viewer.  The Suspense boundary is
// in <Shell>.  The auth routes (callback, unauthorized), AuthGate and
// the Shell stay eager so the sign-in flow never waits on a chunk.
//
// Pages use named exports; React.lazy wants a module whose default
// export is the component, so adapt by name.
function lazyPage<K extends string>(
  load: () => Promise<Record<K, ComponentType>>,
  name: K,
) {
  return lazy(() =>
    load().then((m: Record<K, ComponentType> | undefined) =>
      // When main.tsx's vite:preloadError handler takes over a failed
      // chunk load it reloads the page, and Vite resolves the import
      // with undefined.  Stay suspended (spinner) until the reload lands.
      m ? { default: m[name] } : new Promise<never>(() => {}),
    ),
  );
}

const DashboardPage = lazyPage(() => import("@/pages/dashboard"), "DashboardPage");
const KitsPage = lazyPage(() => import("@/pages/kits"), "KitsPage");
const KitDetailPage = lazyPage(() => import("@/pages/kit-detail"), "KitDetailPage");
const InvestigationsPage = lazyPage(() => import("@/pages/investigations"), "InvestigationsPage");
const InvestigationDetailPage = lazyPage(() => import("@/pages/investigation-detail"), "InvestigationDetailPage");
const IndicatorsPage = lazyPage(() => import("@/pages/indicators"), "IndicatorsPage");
const ActorsPage = lazyPage(() => import("@/pages/actors"), "ActorsPage");
const ActorDetailPage = lazyPage(() => import("@/pages/actor-detail"), "ActorDetailPage");
const CampaignsPage = lazyPage(() => import("@/pages/campaigns"), "CampaignsPage");
const CampaignDetailPage = lazyPage(() => import("@/pages/campaign-detail"), "CampaignDetailPage");
const FamiliesPage = lazyPage(() => import("@/pages/families"), "FamiliesPage");
const FamilyDetailPage = lazyPage(() => import("@/pages/family-detail"), "FamilyDetailPage");
const PhishDiffPage = lazyPage(() => import("@/pages/phish-diff"), "PhishDiffPage");
const StageDetailPage = lazyPage(() => import("@/pages/stage-detail"), "StageDetailPage");
const FlowDiffPage = lazyPage(() => import("@/pages/flow-diff"), "FlowDiffPage");
const StageClustersPage = lazyPage(() => import("@/pages/stage-clusters"), "StageClustersPage");
const YaraPage = lazyPage(() => import("@/pages/yara"), "YaraPage");
const PhishMatchPage = lazyPage(() => import("@/pages/phish-match"), "PhishMatchPage");
const PhishMatchInboxPage = lazyPage(() => import("@/pages/phish-match-inbox"), "PhishMatchInboxPage");
const PhishPrintPage = lazyPage(() => import("@/pages/phishprint"), "PhishPrintPage");
const VictimDetailPage = lazyPage(() => import("@/pages/victim-detail"), "VictimDetailPage");
const NotFoundPage = lazyPage(() => import("@/pages/not-found"), "NotFoundPage");

export function App() {
  return (
    <Routes>
      {/* /auth/callback and /unauthorized render OUTSIDE the AuthGate
          so the gate doesn't redirect away from them mid-flow. */}
      <Route path="auth/callback" element={<AuthCallback />} />
      <Route path="unauthorized" element={<UnauthorizedPage />} />
      {/* Everything else flows through AuthGate, which is a no-op in
          disabled mode and triggers OIDC sign-in otherwise. */}
      <Route
        element={
          <AuthGate>
            <Shell />
          </AuthGate>
        }
      >
        <Route index element={<DashboardPage />} />
        <Route path="kits" element={<KitsPage />} />
        <Route path="kits/:id" element={<KitDetailPage />} />
        <Route path="investigations" element={<InvestigationsPage />} />
        <Route path="investigations/:id" element={<InvestigationDetailPage />} />
        <Route path="indicators" element={<IndicatorsPage />} />
        <Route path="actors" element={<ActorsPage />} />
        <Route path="actors/:id" element={<ActorDetailPage />} />
        <Route path="campaigns" element={<CampaignsPage />} />
        <Route path="campaigns/:id" element={<CampaignDetailPage />} />
        <Route path="families" element={<FamiliesPage />} />
        <Route path="families/:id" element={<FamilyDetailPage />} />
        <Route path="yara" element={<YaraPage />} />
        <Route path="phish-diff" element={<PhishDiffPage />} />
        <Route path="stages/:id" element={<StageDetailPage />} />
        <Route path="flow-diff" element={<FlowDiffPage />} />
        <Route path="stage-clusters" element={<StageClustersPage />} />
        <Route path="phish-match" element={<PhishMatchInboxPage />} />
        <Route path="phish-match/:kitId" element={<PhishMatchPage />} />
        <Route path="phishprint" element={<PhishPrintPage />} />
        <Route path="phishprint/victims/:id" element={<VictimDetailPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
