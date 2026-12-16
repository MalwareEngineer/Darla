import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { indicators } from "@/lib/api";
import type { IndicatorType } from "@/types/api";

// Both list hooks keep the previous page's rows on screen while the
// next page, filter or search loads, instead of flashing a skeleton.

export function useIndicators(
  params?: { offset?: number; limit?: number; type_filter?: IndicatorType },
  enabled = true,
) {
  return useQuery({
    queryKey: ["indicators", params],
    queryFn: () => indicators.list(params),
    enabled,
    placeholderData: keepPreviousData,
  });
}

export function useIndicatorSearch(query: string, params?: { offset?: number; limit?: number; type_filter?: IndicatorType }) {
  return useQuery({
    queryKey: ["indicators-search", query, params],
    queryFn: () => indicators.search(query, params),
    enabled: query.length > 0,
    placeholderData: keepPreviousData,
  });
}

export function useIndicatorStats(options?: { refetchInterval?: number | false }) {
  return useQuery({
    queryKey: ["indicator-stats"],
    queryFn: () => indicators.stats(),
    refetchInterval: options?.refetchInterval,
  });
}

export function useIndicator(id: string) {
  return useQuery({
    queryKey: ["indicator", id],
    queryFn: () => indicators.get(id),
    enabled: !!id,
  });
}
