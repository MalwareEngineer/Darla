import { useEffect, useLayoutEffect } from "react";

const SUFFIX = " · Darla";

// Tab title for each top-level section, keyed by the path's first
// segment.  Detail pages refine it with the record's name.
const SECTION_TITLES: Record<string, string> = {
  "": "Dashboard",
  kits: "Kits",
  investigations: "Investigations",
  indicators: "Indicators",
  actors: "Actors",
  campaigns: "Campaigns",
  families: "Families",
  yara: "YARA",
  "phish-diff": "PhishDiff",
  "flow-diff": "Flow diff",
  stages: "Stage",
  "stage-clusters": "Stage clusters",
  "phish-match": "PhishMatch",
  phishprint: "PhishPrint",
};

/**
 * The Shell's default tab title for ``pathname``, e.g. "Kits · Darla".
 * A layout effect, so it lands before any page's own (passive)
 * ``useDocumentTitle`` effect and never overwrites it.
 */
export function useSectionTitle(pathname: string) {
  useLayoutEffect(() => {
    const section = SECTION_TITLES[pathname.split("/")[1] ?? ""];
    document.title = section ? `${section}${SUFFIX}` : `Not found${SUFFIX}`;
  }, [pathname]);
}

/** Sets the tab title to ``title · Darla`` once ``title`` is known. */
export function useDocumentTitle(title: string | null | undefined) {
  useEffect(() => {
    if (title) document.title = `${title}${SUFFIX}`;
  }, [title]);
}
