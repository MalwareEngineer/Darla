import { Button } from "@/components/ui/button";
import { ChevronLeft, ChevronRight } from "lucide-react";

interface PaginationProps {
  offset: number;
  limit: number;
  total: number;
  onOffsetChange: (offset: number) => void;
}

export function Pagination({ offset, limit, total, onOffsetChange }: PaginationProps) {
  const page = Math.floor(offset / limit) + 1;
  const totalPages = Math.ceil(total / limit);

  // An empty table already says so; no "No results" / "Page 1 of 1".
  if (total === 0 && offset === 0) return null;

  // Arrows only when there's somewhere to go.  A page past the end (an
  // old ?page= link after deletes) keeps them so the user can get back.
  const showNav = totalPages > 1 || page > 1;

  return (
    <div className="flex items-center justify-between text-sm text-muted-foreground">
      <span>
        {offset < total
          ? `Showing ${offset + 1}–${Math.min(offset + limit, total)} of ${total.toLocaleString()}`
          : `${total.toLocaleString()} in total`}
      </span>
      {showNav && (
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={page <= 1}
            aria-label="Previous page"
            onClick={() => onOffsetChange(Math.max(0, Math.min(offset - limit, (totalPages - 1) * limit)))}
          >
            <ChevronLeft className="h-4 w-4" />
          </Button>
          <span>
            Page {page} of {Math.max(totalPages, 1)}
          </span>
          <Button
            variant="outline"
            size="sm"
            disabled={page >= totalPages}
            aria-label="Next page"
            onClick={() => onOffsetChange(offset + limit)}
          >
            <ChevronRight className="h-4 w-4" />
          </Button>
        </div>
      )}
    </div>
  );
}
