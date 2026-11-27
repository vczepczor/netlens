import { Activity, Loader2 } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Button } from "@/components/ui/button";
import type { PingMethod } from "@/lib/bindings";
import { formatMs, formatPercent, pingStats, usePing } from "@/lib/diag";

const QUICK_TEST = { count: 5, intervalMs: 300, timeoutMs: 1500 };

/** Quick latency test of the default gateway (5 pings). */
export function GatewayTest({ gateway }: { gateway: string }) {
  const { t } = useTranslation();
  const ping = usePing();
  const stats = pingStats(ping.events);
  const failed = ping.events.find((e) => e.type === "failed");
  const allLost = stats !== null && stats.sent > 0 && stats.received === 0;

  const run = (method: PingMethod) => void ping.run(gateway, { ...QUICK_TEST, method });

  return (
    <div className="space-y-2">
      <Button size="sm" variant="outline" disabled={ping.running} onClick={() => run({ kind: "auto" })}>
        {ping.running ? <Loader2 className="animate-spin" /> : <Activity />}
        {ping.running ? t("myNetwork.testingGateway") : t("myNetwork.testGateway")}
      </Button>

      {stats && !allLost && (
        <p className="text-sm" data-testid="gateway-result">
          {t("myNetwork.gatewayResult", {
            avg: formatMs(stats.avgMs),
            loss: formatPercent(stats.lossPercent),
          })}
        </p>
      )}

      {allLost && (
        <div className="space-y-2 rounded-lg border bg-muted/40 p-3 text-sm">
          <p className="font-medium">{t("myNetwork.gatewayNoReply")}</p>
          <p className="text-muted-foreground">{t("myNetwork.gatewayBlocksHint")}</p>
          <Button size="sm" variant="secondary" onClick={() => run({ kind: "tcp", port: 80 })}>
            {t("myNetwork.tryTcp")}
          </Button>
        </div>
      )}

      {failed?.type === "failed" && <ErrorAlert error={failed.error} />}
      {ping.startError != null && <ErrorAlert error={ping.startError} />}
    </div>
  );
}
