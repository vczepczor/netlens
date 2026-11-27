import {
  Activity,
  FileText,
  History,
  LayoutDashboard,
  MonitorSmartphone,
  Radar,
  Settings,
  ShieldAlert,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  path: string;
  /** Key under `nav.*` in the i18n files. */
  labelKey:
    | "dashboard"
    | "devices"
    | "scan"
    | "diagnostics"
    | "findings"
    | "history"
    | "reports"
    | "settings";
  icon: LucideIcon;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { path: "/", labelKey: "dashboard", icon: LayoutDashboard },
  { path: "/devices", labelKey: "devices", icon: MonitorSmartphone },
  { path: "/scan", labelKey: "scan", icon: Radar },
  { path: "/diagnostics", labelKey: "diagnostics", icon: Activity },
  { path: "/findings", labelKey: "findings", icon: ShieldAlert },
  { path: "/history", labelKey: "history", icon: History },
  { path: "/reports", labelKey: "reports", icon: FileText },
  { path: "/settings", labelKey: "settings", icon: Settings },
];
