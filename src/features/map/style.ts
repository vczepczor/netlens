import {
  CircleHelp,
  Cpu,
  HardDrive,
  Laptop,
  Printer,
  Router,
  Smartphone,
  Tv,
  type LucideIcon,
} from "lucide-react";

import type { DeviceKind, MapNodeData } from "@/features/map/model";

export const KIND_ICON: Record<DeviceKind, LucideIcon> = {
  router: Router,
  printer: Printer,
  media: Tv,
  mobile: Smartphone,
  nas: HardDrive,
  computer: Laptop,
  iot: Cpu,
  unknown: CircleHelp,
};

/** Border and background per risk level (same scale as the Findings screen). */
export const RISK_STYLE: Record<MapNodeData["risk"], string> = {
  none: "border-border",
  low: "border-sky-500 bg-sky-50 dark:bg-sky-950/40",
  medium: "border-amber-500 bg-amber-50 dark:bg-amber-950/40",
  high: "border-orange-600 bg-orange-50 dark:bg-orange-950/40",
  critical: "border-red-600 bg-red-50 dark:bg-red-950/40",
};
