import { Component, type ReactNode } from "react";
import { Button } from "@/components/ui/button";

interface Props {
  /** Clears the error when it changes; the Shell passes the pathname. */
  resetKey: string;
  children: ReactNode;
}

interface State {
  error: Error | null;
  resetKey: string;
}

/**
 * Catches a route chunk that fails to load (network drop, or a redeploy
 * removed it and the one automatic reload in main.tsx didn't help) and
 * any page that throws while rendering.  The Shell stays up and the user
 * gets a way out instead of a blank screen.  Navigating to another path
 * resets it without remounting pages on every navigation.
 */
export class RouteErrorBoundary extends Component<Props, State> {
  constructor(props: Props) {
    super(props);
    this.state = { error: null, resetKey: props.resetKey };
  }

  static getDerivedStateFromError(error: unknown): Partial<State> {
    return { error: error instanceof Error ? error : new Error(String(error)) };
  }

  static getDerivedStateFromProps(props: Props, state: State): Partial<State> | null {
    if (props.resetKey !== state.resetKey) {
      return { error: null, resetKey: props.resetKey };
    }
    return null;
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    return (
      <div className="flex h-full min-h-48 items-center justify-center">
        <div
          role="alert"
          className="max-w-md rounded-lg border border-destructive/40 bg-destructive/5 p-6 text-sm"
        >
          <h1 className="text-lg font-semibold text-destructive">This page failed to load</h1>
          <p className="mt-2 text-foreground">
            Darla may have been updated since this tab opened, or the network
            dropped. Reloading usually fixes it.
          </p>
          <pre className="mt-3 overflow-auto rounded bg-muted p-2 text-xs text-muted-foreground">
            {error.message}
          </pre>
          <Button variant="outline" size="sm" className="mt-4" onClick={() => window.location.reload()}>
            Reload
          </Button>
        </div>
      </div>
    );
  }
}
