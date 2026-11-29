import {
  Activity,
  FileText,
  History,
  House,
  MonitorSmartphone,
  Network,
  Radar,
  Settings,
  ShieldAlert,
  Wifi,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  path: string;
  /** Key under `nav.*` in the i18n files. */
  labelKey:
    | "dashboard"
    | "devices"
    | "map"
    | "scan"
    | "diagnostics"
    | "wifi"
    | "findings"
    | "history"
    | "reports"
    | "settings";
  icon: LucideIcon;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { path: "/", labelKey: "dashboard", icon: House },
  { path: "/devices", labelKey: "devices", icon: MonitorSmartphone },
  { path: "/map", labelKey: "map", icon: Network },
  { path: "/scan", labelKey: "scan", icon: Radar },
  { path: "/diagnostics", labelKey: "diagnostics", icon: Activity },
  { path: "/wifi", labelKey: "wifi", icon: Wifi },
  { path: "/findings", labelKey: "findings", icon: ShieldAlert },
  { path: "/history", labelKey: "history", icon: History },
  { path: "/reports", labelKey: "reports", icon: FileText },
  { path: "/settings", labelKey: "settings", icon: Settings },
];
