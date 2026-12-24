import type { RouteObject } from "react-router";

import { AppLayout } from "@/app/layout/AppLayout";
import { MyNetworkPage } from "@/features/dashboard/MyNetworkPage";
import { DevicesPage } from "@/features/devices/DevicesPage";
import { FindingsPage } from "@/features/findings/FindingsPage";
import { HistoryPage } from "@/features/history/HistoryPage";
import { ScanDetailPage } from "@/features/history/ScanDetailPage";
import { ReportsPage } from "@/features/reports/ReportsPage";
import { ScanPage } from "@/features/scan/ScanPage";
import { SettingsPage } from "@/features/settings/SettingsPage";

/**
 * Route table shared by the app (hash router) and tests (memory router).
 * Pages with big libraries (charts, map) are loaded when first opened, so
 * the window appears sooner.
 */
export const routes: RouteObject[] = [
  {
    Component: AppLayout,
    // Shown for a moment when the window reloads on a page loaded later.
    HydrateFallback: () => null,
    children: [
      { index: true, Component: MyNetworkPage },
      { path: "devices", Component: DevicesPage },
      { path: "map", lazy: async () => ({ Component: (await import("@/features/map/MapPage")).MapPage }) },
      { path: "scan", Component: ScanPage },
      { path: "diagnostics", lazy: async () => ({ Component: (await import("@/features/diagnostics/DiagnosticsPage")).DiagnosticsPage }) },
      { path: "wifi", lazy: async () => ({ Component: (await import("@/features/wifi/WifiPage")).WifiPage }) },
      { path: "capture", lazy: async () => ({ Component: (await import("@/features/capture/CapturePage")).CapturePage }) },
      { path: "findings", Component: FindingsPage },
      { path: "history", Component: HistoryPage },
      { path: "history/:scanId", Component: ScanDetailPage },
      { path: "reports", Component: ReportsPage },
      { path: "settings", Component: SettingsPage },
    ],
  },
];
