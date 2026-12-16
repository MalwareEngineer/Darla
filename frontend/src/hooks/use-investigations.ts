import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { investigations } from "@/lib/api";

/** How often an investigation view re-polls while it is still running. */
export const INVESTIGATION_REFRESH_MS = 5000;

/** True while Darla is still working through an investigation's kits. */
export function isInvestigationRunning(status: string | undefined): boolean {
  return status === "pending" || status === "in_progress";
}

export function useInvestigations(
  offset = 0,
  limit = 50,
  options?: { refetchInterval?: number | false },
) {
  return useQuery({
    queryKey: ["investigations", offset, limit],
    queryFn: () => investigations.list(offset, limit),
    refetchInterval:
      options?.refetchInterval ??
      ((query) =>
        query.state.data?.items.some((i) => isInvestigationRunning(i.status))
          ? INVESTIGATION_REFRESH_MS
          : false),
  });
}

/** One investigation; re-polls while it is running. */
export function useInvestigation(id: string) {
  return useQuery({
    queryKey: ["investigation", id],
    queryFn: () => investigations.get(id),
    enabled: !!id,
    refetchInterval: (query) =>
      isInvestigationRunning(query.state.data?.status) ? INVESTIGATION_REFRESH_MS : false,
  });
}

export function useInvestigationTree(id: string, options?: { refetchInterval?: number | false }) {
  return useQuery({
    queryKey: ["investigation-tree", id],
    queryFn: () => investigations.tree(id),
    enabled: !!id,
    refetchInterval: options?.refetchInterval,
  });
}

export function useInvestigationKits(id: string, offset = 0, limit = 50) {
  return useQuery({
    queryKey: ["investigation-kits", id, offset, limit],
    queryFn: () => investigations.kits(id, offset, limit),
    enabled: !!id,
  });
}

export function useCreateInvestigation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (data: {
      name: string;
      url: string;
      max_depth?: number;
      actor_id?: string;
      campaign_id?: string;
      family_id?: string;
    }) => investigations.create(data),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["investigations"] }),
  });
}

export function useCreateInvestigationFromFile() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (formData: FormData) => investigations.createFromFile(formData),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["investigations"] }),
  });
}

export function useUpdateInvestigation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, ...data }: { id: string; description?: string }) =>
      investigations.update(id, data),
    onSuccess: (_data, vars) => {
      qc.invalidateQueries({ queryKey: ["investigation", vars.id] });
      qc.invalidateQueries({ queryKey: ["investigations"] });
    },
  });
}

export function useDeleteInvestigation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => investigations.delete(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["investigations"] });
      qc.invalidateQueries({ queryKey: ["kits"] });
    },
  });
}

export function useBulkDeleteInvestigations() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (ids: string[]) => investigations.bulkDelete(ids),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["investigations"] });
      qc.invalidateQueries({ queryKey: ["kits"] });
    },
  });
}
