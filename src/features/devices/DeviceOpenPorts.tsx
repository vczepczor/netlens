import { Radar } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useHostServices } from "@/lib/portscan";

/** Known open ports of a device plus a shortcut to scan it. */
export function DeviceOpenPorts({ ip }: { ip: string }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const services = useHostServices(ip);

  return (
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
  );
}
