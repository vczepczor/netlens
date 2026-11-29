import { useMutation } from "@tanstack/react-query";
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
import { commands } from "@/lib/bindings";

interface Props {
  open: boolean;
  onClose: () => void;
}

/** Confirmation before NetScope restarts itself as administrator (Windows UAC). */
export function RestartElevatedDialog({ open, onClose }: Props) {
  const { t } = useTranslation();
  // On success the app quits, so only the pending and error states matter.
  const restart = useMutation({ mutationFn: () => commands.restartElevated() });

  const close = () => {
    restart.reset();
    onClose();
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !o && close()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("settings.extendedMode.restart.title")}</DialogTitle>
          <DialogDescription>{t("settings.extendedMode.restart.description")}</DialogDescription>
        </DialogHeader>
        <ul className="list-disc space-y-1 pl-5 text-sm text-muted-foreground">
          <li>{t("settings.extendedMode.restart.scans")}</li>
          <li>{t("settings.extendedMode.restart.otherAccount")}</li>
        </ul>
        {restart.error != null && <ErrorAlert error={restart.error} />}
        <DialogFooter>
          <Button variant="outline" onClick={close}>
            {t("settings.extendedMode.restart.cancel")}
          </Button>
          <Button onClick={() => restart.mutate()} disabled={restart.isPending}>
            {t(restart.isPending ? "settings.extendedMode.restart.waiting" : "settings.extendedMode.restart.confirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
