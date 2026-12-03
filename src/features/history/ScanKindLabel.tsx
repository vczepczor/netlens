import { MonitorSmartphone, Radar, Router } from "lucide-react";
import { useTranslation } from "react-i18next";

/** Icon and translated name of a scan kind (`discovery`, `ports`, `upnp`). */
export function ScanKindLabel({ kind }: { kind: string }) {
  const { t } = useTranslation();
  const Icon = kind === "ports" ? Radar : kind === "upnp" ? Router : MonitorSmartphone;
  return (
    <span className="flex items-center gap-1.5">
      <Icon className="size-4 text-muted-foreground" />
      {t(`history.kind.${kind}`, { defaultValue: kind })}
    </span>
  );
}
