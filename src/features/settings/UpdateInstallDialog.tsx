import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { commands, type UpdateInfo, type UpdateProgress } from "@/lib/bindings";
import { installUpdate, progressPercent } from "@/lib/update";

interface Props {
  update: UpdateInfo;
  open: boolean;
  onClose: () => void;
}

interface Progress {
  phase: "downloading" | "installing";
  downloaded: number;
  total: number | null;
}

function nextProgress(prev: Progress | null, event: UpdateProgress): Progress {
  switch (event.event) {
    case "started":
      return { phase: "downloading", downloaded: 0, total: event.total };
    case "progress":
      return { phase: "downloading", downloaded: event.downloaded ?? 0, total: prev?.total ?? null };
    case "installing":
      return { phase: "installing", downloaded: prev?.downloaded ?? 0, total: prev?.total ?? null };
  }
}

/** Confirmation and progress of installing an update; NetScope restarts at the end. */
export function UpdateInstallDialog({ update, open, onClose }: Props) {
  const { t } = useTranslation();
  const [progress, setProgress] = useState<Progress | null>(null);
  // Scans and diagnostics the restart would stop.
  const running = useQuery({
    queryKey: ["updateRunningOperations"],
    queryFn: () => commands.updateRunningOperations(),
    enabled: open,
    staleTime: 0,
  });
  // On success NetScope restarts, so only the pending and error states matter.
  const install = useMutation({
    mutationFn: () => installUpdate((e) => setProgress((prev) => nextProgress(prev, e))),
  });

  const close = () => {
    if (install.isPending) return;
    install.reset();
    setProgress(null);
    onClose();
  };

  const percent = progress ? progressPercent(progress.downloaded, progress.total) : null;
  const busyCount = running.data ?? 0;

  return (
    <Dialog open={open} onOpenChange={(o) => !o && close()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("updates.install.title", { version: update.version })}</DialogTitle>
          <DialogDescription>{t("updates.install.description")}</DialogDescription>
        </DialogHeader>
        {busyCount > 0 && !install.isPending && (
          <p className="rounded-md border border-amber-500/50 bg-amber-500/10 p-3 text-sm text-amber-800 dark:text-amber-300">
            {t("updates.install.running", { count: busyCount })}
          </p>
        )}
        {install.isPending && (
          <div className="space-y-2" role="status">
            <div
              className="h-2 overflow-hidden rounded-full bg-muted"
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={percent ?? undefined}
            >
              <div
                className="h-full bg-primary transition-[width]"
                style={{ width: `${progress?.phase === "installing" ? 100 : (percent ?? 0)}%` }}
              />
            </div>
            <p className="text-sm text-muted-foreground">
              {progress?.phase === "installing"
                ? t("updates.install.installing")
                : percent != null
                  ? t("updates.install.downloadingPercent", { percent })
                  : t("updates.install.downloading")}
            </p>
          </div>
        )}
        {install.error != null && <ErrorAlert error={install.error} />}
        <DialogFooter>
          <Button variant="outline" onClick={close} disabled={install.isPending}>
            {t("updates.install.cancel")}
          </Button>
          <Button onClick={() => install.mutate()} disabled={install.isPending}>
            {t("updates.install.confirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
