import { NavLink } from "react-router-dom";
import {
  LayoutDashboard,
  Package,
  GitBranch,
  Search,
  Users,
  Target,
  Layers,
  ChevronLeft,
  ChevronRight,
  FileDiff,
  Sparkles,
  Fingerprint,
  ScanLine,
  Workflow,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { DarlaLogo } from "@/components/shared/darla-logo";
import { useState } from "react";

const navItems = [
  { to: "/", icon: LayoutDashboard, label: "Dashboard" },
  { to: "/kits", icon: Package, label: "Kits" },
  { to: "/investigations", icon: GitBranch, label: "Investigations" },
  { to: "/indicators", icon: Search, label: "Indicators" },
  { to: "/actors", icon: Users, label: "Actors" },
  { to: "/campaigns", icon: Target, label: "Campaigns" },
  { to: "/families", icon: Layers, label: "Families" },
  { to: "/yara", icon: ScanLine, label: "YARA" },
  { to: "/phish-diff", icon: FileDiff, label: "PhishDiff" },
  { to: "/stage-clusters", icon: Workflow, label: "Stage Clusters" },
  { to: "/phish-match", icon: Sparkles, label: "PhishMatch" },
  { to: "/phishprint", icon: Fingerprint, label: "PhishPrint" },
];

const COLLAPSED_KEY = "darla:sidebar-collapsed";

function readCollapsed(): boolean {
  try {
    return localStorage.getItem(COLLAPSED_KEY) === "1";
  } catch {
    return false; // storage blocked (private mode, policy): just don't remember
  }
}

export function Sidebar() {
  const [collapsed, setCollapsedState] = useState(readCollapsed);
  const setCollapsed = (next: boolean) => {
    setCollapsedState(next);
    try {
      localStorage.setItem(COLLAPSED_KEY, next ? "1" : "0");
    } catch {
      // not persisted; the toggle still works for this tab
    }
  };

  return (
    <aside
      className={cn(
        "flex flex-col border-r border-border bg-sidebar text-sidebar-foreground transition-all duration-200",
        collapsed ? "w-16" : "w-56"
      )}
    >
      <div
        className={cn(
          "flex h-14 items-center border-b border-border",
          collapsed ? "justify-center px-2" : "px-4",
        )}
      >
        <NavLink to="/" aria-label="Darla dashboard" className="rounded-md outline-none focus-visible:ring-3 focus-visible:ring-ring/50">
          <DarlaLogo variant={collapsed ? "mark" : "full"} />
        </NavLink>
      </div>

      <nav className="flex-1 space-y-1 p-2">
        {navItems.map(({ to, icon: Icon, label }) => (
          <NavLink
            key={to}
            to={to}
            end={to === "/"}
            title={collapsed ? label : undefined}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors",
                isActive
                  ? "bg-sidebar-accent text-sidebar-accent-foreground"
                  : "text-muted-foreground hover:bg-sidebar-accent/50 hover:text-sidebar-accent-foreground"
              )
            }
          >
            <Icon className="h-4 w-4 shrink-0" />
            {!collapsed && <span>{label}</span>}
          </NavLink>
        ))}
      </nav>

      <div className="border-t border-border p-2">
        <Button
          variant="ghost"
          size="sm"
          className="w-full justify-center"
          onClick={() => setCollapsed(!collapsed)}
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          {collapsed ? <ChevronRight className="h-4 w-4" /> : <ChevronLeft className="h-4 w-4" />}
        </Button>
      </div>
    </aside>
  );
}
