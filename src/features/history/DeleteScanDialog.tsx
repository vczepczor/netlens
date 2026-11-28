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
import type { ScanRecord } from "@/lib/bindings";
import { formatDateTime, useDeleteScan } from "@/lib/history";

interface Props {
  /** Scan to delete; `null` closes the dialog. */
  scan: ScanRecord | null;
  onClose: () => void;
  onDeleted?: () => void;
}

/** Confirmation before a scan is removed from the history. */
export function DeleteScanDialog({ scan, onClose, onDeleted }: Props) {
  const { t, i18n } = useTranslation();
  const remove = useDeleteScan();

  const close = () => {
    remove.reset();
    onClose();
  };

  const confirm = () => {
    if (!scan) return;
    remove.mutate(scan.id, {
      onSuccess: () => {
        close();
        onDeleted?.();
      },
    });
  };

  return (
    <Dialog open={scan != null} onOpenChange={(open) => !open && close()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("history.delete.title")}</DialogTitle>
          <DialogDescription>
            {scan &&
              t("history.delete.description", {
                kind: t(`history.kind.${scan.kind}`, { defaultValue: scan.kind }),
                target: scan.target,
                date: formatDateTime(scan.startedMs, i18n.language),
              })}
          </DialogDescription>
        </DialogHeader>
        <p className="text-sm text-muted-foreground">{t("history.delete.keeps")}</p>
        {remove.error != null && <ErrorAlert error={remove.error} />}
        <DialogFooter>
          <Button variant="outline" onClick={close}>
            {t("history.delete.cancel")}
          </Button>
          <Button variant="destructive" onClick={confirm} disabled={remove.isPending}>
            {t("history.delete.confirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
