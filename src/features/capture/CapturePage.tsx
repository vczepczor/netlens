import { useEffect } from "react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { CaptureNotice } from "@/features/capture/CaptureNotice";
import { CaptureStatisticsView } from "@/features/capture/CaptureStatisticsView";
import { CaptureToolbar } from "@/features/capture/CaptureToolbar";
import { DisplayFilterBar } from "@/features/capture/DisplayFilterBar";
import { PacketDetailPane } from "@/features/capture/PacketDetailPane";
import { PacketList } from "@/features/capture/PacketList";
import { useCaptureStore } from "@/lib/capture";

/**
 * Packet capture ("Wireshark-lite"): record or open a capture, browse the
 * packets, inspect one packet layer by layer and its bytes, statistics.
 */
export function CapturePage() {
  const { t } = useTranslation();
  const ready = useCaptureStore((s) => s.ready);
  const noticeAccepted = useCaptureStore((s) => s.noticeAccepted);
  const error = useCaptureStore((s) => s.error);
  const init = useCaptureStore((s) => s.init);

  useEffect(() => {
    void init();
  }, [init]);

  return (
    <div className="flex h-full min-h-[560px] flex-col gap-3">
      <header className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("capture.title")}</h1>
        <p className="text-muted-foreground">{t("capture.subtitle")}</p>
      </header>

      {!ready && <p className="text-sm text-muted-foreground">{t("capture.loading")}</p>}
      {ready && !noticeAccepted && <CaptureNotice />}
      {ready && noticeAccepted && (
        <>
          <CaptureToolbar />
          {error != null && <ErrorAlert error={error} />}
          <Tabs defaultValue="packets" className="flex min-h-0 flex-1 flex-col">
            <TabsList>
              <TabsTrigger value="packets">{t("capture.tabs.packets")}</TabsTrigger>
              <TabsTrigger value="statistics">{t("capture.tabs.statistics")}</TabsTrigger>
            </TabsList>
            <TabsContent value="packets" className="flex min-h-0 flex-1 flex-col gap-2">
              <DisplayFilterBar />
              <PacketList />
              <PacketDetailPane />
            </TabsContent>
            <TabsContent value="statistics" className="min-h-0 flex-1 overflow-y-auto">
              <CaptureStatisticsView />
            </TabsContent>
          </Tabs>
        </>
      )}
    </div>
  );
}
