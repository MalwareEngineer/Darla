import { Link, useLocation } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { PageMessage } from "@/components/shared/resource-state";

/** Catch-all for routes that match nothing, inside the app shell. */
export function NotFoundPage() {
  const { pathname } = useLocation();
  return (
    <PageMessage
      title="Page not found"
      actions={
        <Button size="sm" render={<Link to="/" />} nativeButton={false}>
          Go to the dashboard
        </Button>
      }
    >
      There's nothing at <code className="font-mono text-foreground">{pathname}</code>.
    </PageMessage>
  );
}
