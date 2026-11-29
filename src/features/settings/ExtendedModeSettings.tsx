import { useEffect, useRef, useState } from "react";
import { RefreshCw, ShieldPlus } from "lucide-react";
import { useTranslation } from "react-i18next";
import { useLocation } from "react-router";

import { ErrorAlert } from "@/components/ErrorAlert";
import { ExternalLink } from "@/components/ExternalLink";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { RestartElevatedDialog } from "@/features/settings/RestartElevatedDialog";
import type { PrivilegeStatus } from "@/lib/bindings";
import { EXTENDED_MODE_ANCHOR, canOfferRestart, hintKey } from "@/lib/privilege";
import { usePrivilegeStatus, useRecheckPrivileges } from "@/lib/queries";

const NPCAP_URL = "https://npcap.com/#download";

/** Explains standard vs. extended mode and what is missing for the extended one. */
export function ExtendedModeSettings() {
  const { t } = useTranslation();
  const status = usePrivilegeStatus();
  const recheck = useRecheckPrivileges();
  const cardRef = useRef<HTMLDivElement>(null);
  const { hash } = useLocation();
  const [confirmRestart, setConfirmRestart] = useState(false);

  // The header badge opens Settings at this card.
  useEffect(() => {
    if (hash === `#${EXTENDED_MODE_ANCHOR}`) cardRef.current?.scrollIntoView({ block: "start" });
  }, [hash]);

  const data = status.data;
  const active = data?.mode === "extended";

  return (
    <Card className="max-w-xl scroll-mt-6" id={EXTENDED_MODE_ANCHOR} ref={cardRef}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          {t("settings.extendedMode.title")}
          {data && (
            <Badge variant={active ? "default" : "outline"}>
              {t(active ? "settings.extendedMode.active" : "settings.extendedMode.inactive")}
            </Badge>
          )}
        </CardTitle>
        <CardDescription>{t("settings.extendedMode.description")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        <p className="text-muted-foreground">{t("settings.extendedMode.features")}</p>
        {data && <StatusRows status={data} />}
        {data && !active && <Instructions status={data} />}
        {(status.error ?? recheck.error) != null && <ErrorAlert error={status.error ?? recheck.error} />}
        <div className="flex flex-wrap gap-2">
          {data && canOfferRestart(data) && (
            <Button size="sm" onClick={() => setConfirmRestart(true)}>
              <ShieldPlus />
              {t("settings.extendedMode.restart.button")}
            </Button>
          )}
          <Button variant="outline" size="sm" disabled={recheck.isPending} onClick={() => recheck.mutate()}>
            <RefreshCw className={recheck.isPending ? "animate-spin" : undefined} />
            {t(recheck.isPending ? "settings.extendedMode.checking" : "settings.extendedMode.recheck")}
          </Button>
        </div>
        <RestartElevatedDialog open={confirmRestart} onClose={() => setConfirmRestart(false)} />
      </CardContent>
    </Card>
  );
}

function StatusRows({ status }: { status: PrivilegeStatus }) {
  const { t } = useTranslation();
  const capture = status.capture;
  const library = libraryName(status.os);

  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
      <dt className="text-muted-foreground">
        {t(status.os === "windows" ? "settings.extendedMode.elevated" : "settings.extendedMode.elevatedRoot")}
      </dt>
      <dd>{t(status.elevated ? "settings.extendedMode.yes" : "settings.extendedMode.no")}</dd>
      <dt className="text-muted-foreground">{t("settings.extendedMode.capture")}</dt>
      <dd className="space-y-0.5">
        <p>
          {t(`settings.extendedMode.captureState.${capture.state}`, {
            interface: capture.state === "available" ? capture.interface : "",
            library,
          })}
        </p>
        {"library" in capture && (
          <p className="text-xs text-muted-foreground">
            {t("settings.extendedMode.library", { library: capture.library })}
          </p>
        )}
        {"detail" in capture && capture.detail && (
          <p className="break-all font-mono text-xs text-muted-foreground">
            {t("settings.extendedMode.detail", { detail: capture.detail })}
          </p>
        )}
      </dd>
    </dl>
  );
}

/** What the user can do to get extended mode, per OS and reason. */
function Instructions({ status }: { status: PrivilegeStatus }) {
  const { t } = useTranslation();
  const key = hintKey(status.os, status.capture);
  if (!key) return null;
  const exe = status.executable ?? "/path/to/netscope";
  const command =
    key === "linuxPermission"
      ? `sudo setcap cap_net_raw,cap_net_admin=eip "${exe}"`
      : key === "macosPermission"
        ? `sudo "${exe}"`
        : null;

  return (
    <div className="space-y-2 rounded-lg border bg-muted/40 p-3">
      <p>{t(`settings.extendedMode.hint.${key}`)}</p>
      {command && (
        <pre className="overflow-x-auto rounded bg-background p-2 font-mono text-xs">
          <code>{command}</code>
        </pre>
      )}
      {key === "windowsNpcap" && <ExternalLink href={NPCAP_URL}>{t("settings.extendedMode.openNpcap")}</ExternalLink>}
    </div>
  );
}

function libraryName(os: string) {
  return os === "windows" ? "Npcap" : "libpcap";
}
