import type { RouteObject } from "react-router";

import { AppLayout } from "@/app/layout/AppLayout";
import { CapturePage } from "@/features/capture/CapturePage";
import { MyNetworkPage } from "@/features/dashboard/MyNetworkPage";
import { DevicesPage } from "@/features/devices/DevicesPage";
import { DiagnosticsPage } from "@/features/diagnostics/DiagnosticsPage";
import { FindingsPage } from "@/features/findings/FindingsPage";
import { MapPage } from "@/features/map/MapPage";
import { HistoryPage } from "@/features/history/HistoryPage";
import { ScanDetailPage } from "@/features/history/ScanDetailPage";
import { ReportsPage } from "@/features/reports/ReportsPage";
import { ScanPage } from "@/features/scan/ScanPage";
import { SettingsPage } from "@/features/settings/SettingsPage";
import { WifiPage } from "@/features/wifi/WifiPage";

/** Route table shared by the app (hash router) and tests (memory router). */
export const routes: RouteObject[] = [
  {
    Component: AppLayout,
    children: [
      { index: true, Component: MyNetworkPage },
      { path: "devices", Component: DevicesPage },
      { path: "map", Component: MapPage },
      { path: "scan", Component: ScanPage },
      { path: "diagnostics", Component: DiagnosticsPage },
      { path: "wifi", Component: WifiPage },
      { path: "capture", Component: CapturePage },
      { path: "findings", Component: FindingsPage },
      { path: "history", Component: HistoryPage },
      { path: "history/:scanId", Component: ScanDetailPage },
      { path: "reports", Component: ReportsPage },
      { path: "settings", Component: SettingsPage },
    ],
  },
];
