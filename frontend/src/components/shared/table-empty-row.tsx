import type { ReactNode } from "react";
import { TableCell, TableRow } from "@/components/ui/table";

/**
 * The one way a list table says it's empty.  Wording convention:
 * nothing at all -> "No <things> yet." with a hint on how to get some;
 * a search or filter left nothing -> "No <things> match this search."
 */
export function TableEmptyRow({
  colSpan,
  title,
  hint,
}: {
  colSpan: number;
  title: string;
  hint?: ReactNode;
}) {
  return (
    <TableRow className="hover:bg-transparent">
      <TableCell colSpan={colSpan} className="py-10 text-center whitespace-normal">
        <p className="text-sm font-medium">{title}</p>
        {hint && <p className="mt-1 text-xs text-muted-foreground">{hint}</p>}
      </TableCell>
    </TableRow>
  );
}
