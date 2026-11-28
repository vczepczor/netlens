import { Radar, ShieldAlert } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { SeverityBadge } from "@/features/findings/SeverityBadge";
import { useHostServices } from "@/lib/portscan";
import { isOpen, severityRank, useHostFindings } from "@/lib/security";

/** Open findings of a device with a link to the Findings screen. */
function DeviceFindings({ ip }: { ip: string }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const findings = useHostFindings(ip);
  const open = (findings.data ?? []).filter(isOpen);
  if (open.length === 0) return null;
  const highest = open.reduce((a, b) => (severityRank(b.severity) > severityRank(a.severity) ? b : a)).severity;
  return (
    <div className="flex flex-wrap items-center gap-2" data-testid={`device-findings-${ip}`}>
      <ShieldAlert className="size-4 text-amber-500" />
      <span className="font-medium">{t("devices.detail.findings", { count: open.length })}</span>
      <SeverityBadge severity={highest} />
      <Button
        size="sm"
        variant="link"
        className="h-auto p-0"
        onClick={(e) => {
          e.stopPropagation();
          void navigate(`/findings?host=${encodeURIComponent(ip)}`);
        }}
      >
        {t("devices.detail.showFindings")}
      </Button>
    </div>
  );
}

/** Known open ports of a device plus a shortcut to scan it. */
export function DeviceOpenPorts({ ip }: { ip: string }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const services = useHostServices(ip);

  return (
    <div className="space-y-2">
      <DeviceFindings ip={ip} />
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{t("devices.detail.openPorts")}:</span>
        {services.data && services.data.length > 0 ? (
          services.data.map((s) => (
            <Badge key={s.port} variant="outline" title={s.service.product ?? undefined}>
              {s.port}
              {s.service.name ? ` ${s.service.name}` : ""}
            </Badge>
          ))
        ) : (
          <span className="text-muted-foreground">{t("devices.detail.noPorts")}</span>
        )}
        <Button
          size="sm"
          variant="outline"
          className="ml-auto"
          onClick={(e) => {
            e.stopPropagation();
            void navigate(`/scan?target=${encodeURIComponent(ip)}`);
          }}
        >
          <Radar /> {t("devices.scanPorts")}
        </Button>
      </div>
    </div>
  );
}
