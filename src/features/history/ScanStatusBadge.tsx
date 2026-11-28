import { useTranslation } from "react-i18next";

import { Badge } from "@/components/ui/badge";
import type { ScanStatus } from "@/lib/bindings";

const VARIANT = {
  running: "outline",
  completed: "secondary",
  cancelled: "outline",
  failed: "destructive",
} as const satisfies Record<ScanStatus, string>;

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const { t } = useTranslation();
  return (
    <Badge variant={VARIANT[status]} className="font-normal">
      {t(`history.status.${status}`)}
    </Badge>
  );
}
