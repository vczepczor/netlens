import { Info } from "lucide-react";
import { useTranslation } from "react-i18next";

import { DnsTab } from "@/features/diagnostics/DnsTab";
import { PingTab } from "@/features/diagnostics/PingTab";
import { TraceTab } from "@/features/diagnostics/TraceTab";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

export function DiagnosticsPage() {
  const { t } = useTranslation();

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("diagnostics.title")}</h1>
        <p className="text-muted-foreground">{t("diagnostics.subtitle")}</p>
      </header>

      <Tabs defaultValue="ping">
        <TabsList>
          <TabsTrigger value="ping">{t("diagnostics.tabs.ping")}</TabsTrigger>
          <TabsTrigger value="traceroute">{t("diagnostics.tabs.traceroute")}</TabsTrigger>
          <TabsTrigger value="dns">{t("diagnostics.tabs.dns")}</TabsTrigger>
        </TabsList>
        <TabsContent value="ping" className="pt-4">
          <PingTab />
        </TabsContent>
        <TabsContent value="traceroute" className="pt-4">
          <TraceTab />
        </TabsContent>
        <TabsContent value="dns" className="pt-4">
          <DnsTab />
        </TabsContent>
      </Tabs>

      <p className="flex items-center gap-2 text-xs text-muted-foreground">
        <Info className="size-3.5" />
        {t("diagnostics.limitsHint")}
      </p>
    </div>
  );
}
