import { keepPreviousData, useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { kits } from "@/lib/api";
import type { KitDetail, KitStatus, KitSummary, PaginatedResponse } from "@/types/api";

/** How often a page re-polls while a kit on it is still being processed. */
export const LIVE_REFRESH_MS = 3000;

const IN_FLIGHT_STATUSES: ReadonlySet<KitStatus> = new Set([
  "pending",
  "downloading",
  "downloaded",
  "analyzing",
]);

/** True while the pipeline is still working on a kit in this status. */
export function isKitInFlight(status: KitStatus): boolean {
  return IN_FLIGHT_STATUSES.has(status);
}

function pollWhileAnyInFlight(page: PaginatedResponse<KitSummary> | undefined) {
  return page?.items.some((k) => isKitInFlight(k.status)) ? LIVE_REFRESH_MS : false;
}

function pollWhileKitInFlight(kit: KitDetail | undefined) {
  if (!kit) return false;
  const busy = isKitInFlight(kit.status) || kit.child_kits.some((c) => isKitInFlight(c.status));
  return busy ? LIVE_REFRESH_MS : false;
}

/**
 * A page of kits.  It re-polls on its own while any kit on the page is
 * still in flight; pass ``refetchInterval`` to override that.
 */
export function useKits(
  params?: { offset?: number; limit?: number; status_filter?: KitStatus; source_feed?: string },
  options?: { refetchInterval?: number | false },
) {
  return useQuery({
    queryKey: ["kits", params],
    queryFn: () => kits.list(params),
    // Keep the current rows up while the next page or filter loads.
    placeholderData: keepPreviousData,
    refetchInterval: options?.refetchInterval ?? ((query) => pollWhileAnyInFlight(query.state.data)),
  });
}

/** One kit; re-polls while it or any of its child kits is in flight. */
export function useKit(id: string) {
  return useQuery({
    queryKey: ["kit", id],
    queryFn: () => kits.get(id),
    enabled: !!id,
    refetchInterval: (query) => pollWhileKitInFlight(query.state.data),
  });
}

export function useKitActors(id: string) {
  return useQuery({
    queryKey: ["kit-actors", id],
    queryFn: () => kits.actors(id),
    enabled: !!id,
  });
}

export function useKitSimilar(id: string, threshold?: number) {
  return useQuery({
    queryKey: ["kit-similar", id, threshold],
    queryFn: () => kits.similar(id, threshold),
    enabled: !!id,
  });
}

export function useKitIndicators(id: string, offset = 0, limit = 50) {
  return useQuery({
    queryKey: ["kit-indicators", id, offset, limit],
    queryFn: () => kits.indicators(id, offset, limit),
    enabled: !!id,
  });
}

type EntityIds = { actor_id?: string; campaign_id?: string; family_id?: string };

export function useSubmitKit() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ url, source_feed, entityIds }: { url: string; source_feed?: string; entityIds?: EntityIds }) =>
      kits.submit(url, source_feed, undefined, entityIds),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["kits"] }),
  });
}

export function useUploadKit() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ file, source_feed, entityIds }: { file: File; source_feed?: string; entityIds?: EntityIds }) =>
      kits.upload(file, source_feed, entityIds),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["kits"] }),
  });
}

export function useBulkSubmitKits() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ urls, entityIds }: { urls: string[]; entityIds?: EntityIds }) =>
      kits.bulkSubmit(urls, entityIds),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["kits"] }),
  });
}

export function useBulkUploadKits() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ files, entityIds }: { files: File[]; entityIds?: EntityIds }) =>
      kits.bulkUpload(files, entityIds),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["kits"] }),
  });
}

export function useReanalyzeKit() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => kits.reanalyze(id),
    onSuccess: (_data, id) => qc.invalidateQueries({ queryKey: ["kit", id] }),
  });
}

export function useKitDeletePreview(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ["kit-delete-preview", id],
    queryFn: () => kits.deletePreview(id),
    enabled: !!id && enabled,
  });
}

export function useKitContent(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ["kit-content", id],
    queryFn: () => kits.content(id),
    enabled: !!id && enabled,
  });
}

export function useKitScreenshots(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ["kit-screenshots", id],
    queryFn: () => kits.screenshots(id),
    enabled: !!id && enabled,
  });
}

export function useKitNetworkLog(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ["kit-network-log", id],
    queryFn: () => kits.networkLog(id),
    enabled: !!id && enabled,
  });
}

export function useKitBrowserResources(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ["kit-browser-resources", id],
    queryFn: () => kits.browserResources(id),
    enabled: !!id && enabled,
  });
}

export function useKitDeobfuscationPreview(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ["kit-deob-preview", id],
    queryFn: () => kits.deobfuscationPreview(id),
    enabled: !!id && enabled,
  });
}

export function useForceRedownload() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ url }: { url: string }) => kits.submit(url, undefined, true),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["kits"] }),
  });
}

export function useSearchKits(params: {
  q?: string;
  yara_rule?: string;
  tlsh?: string;
  tlsh_threshold?: number;
  offset?: number;
  limit?: number;
}, enabled: boolean) {
  return useQuery({
    queryKey: ["kit-search", params],
    queryFn: () => kits.search(params),
    enabled,
    placeholderData: keepPreviousData,
    refetchInterval: (query) => pollWhileAnyInFlight(query.state.data),
  });
}

export function useDeleteKit() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => kits.delete(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["kits"] });
      qc.invalidateQueries({ queryKey: ["investigations"] });
    },
  });
}

export function useBulkDeleteKits() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (ids: string[]) => kits.bulkDelete(ids),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["kits"] });
      qc.invalidateQueries({ queryKey: ["investigations"] });
    },
  });
}

export function useAddKitToCampaign() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ kitId, campaignId }: { kitId: string; campaignId: string }) =>
      kits.addToCampaign(kitId, campaignId),
    onSuccess: (_data, vars) => {
      qc.invalidateQueries({ queryKey: ["kit", vars.kitId] });
      qc.invalidateQueries({ queryKey: ["campaigns"] });
    },
  });
}

export function useAddKitToActor() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ kitId, actorId }: { kitId: string; actorId: string }) =>
      kits.addToActor(kitId, actorId),
    onSuccess: (_data, vars) => {
      qc.invalidateQueries({ queryKey: ["kit", vars.kitId] });
      qc.invalidateQueries({ queryKey: ["kit-actors", vars.kitId] });
      qc.invalidateQueries({ queryKey: ["actors"] });
    },
  });
}

export function useAddKitToFamily() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ kitId, familyId }: { kitId: string; familyId: string }) =>
      kits.addToFamily(kitId, familyId),
    onSuccess: (_data, vars) => {
      qc.invalidateQueries({ queryKey: ["kit", vars.kitId] });
      qc.invalidateQueries({ queryKey: ["families"] });
    },
  });
}
