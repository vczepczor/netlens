import { useTranslation } from "react-i18next";

import { Badge } from "@/components/ui/badge";
import type { Severity } from "@/lib/bindings";
import { SEVERITY_CLASS } from "@/lib/security";
import { cn } from "@/lib/utils";

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const { t } = useTranslation();
  return (
    <Badge variant="outline" className={cn(SEVERITY_CLASS[severity], className)}>
      {t(`findings.severity.${severity}`)}
    </Badge>
  );
}
