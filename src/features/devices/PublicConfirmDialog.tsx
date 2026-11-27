import { useState } from "react";
import { ShieldAlert } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";

interface Props {
  target: string | null;
  onConfirm: () => void;
  onCancel: () => void;
}

/**
 * Asks the user to confirm authorization before scanning public addresses.
 * The backend requires this confirmation and records it in the audit log.
 */
export function PublicConfirmDialog({ target, onConfirm, onCancel }: Props) {
  const { t } = useTranslation();
  const [checked, setChecked] = useState(false);

  return (
    <Dialog
      open={target !== null}
      onOpenChange={(open) => {
        if (!open) {
          setChecked(false);
          onCancel();
        }
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ShieldAlert className="size-5 text-amber-500" />
            {t("devices.confirm.title")}
          </DialogTitle>
          <DialogDescription>{t("devices.confirm.body", { target })}</DialogDescription>
        </DialogHeader>
        <div className="flex items-start gap-2">
          <Checkbox id="confirm-public" checked={checked} onCheckedChange={(v) => setChecked(v === true)} />
          <Label htmlFor="confirm-public" className="leading-snug font-normal">
            {t("devices.confirm.checkbox")}
          </Label>
        </div>
        <p className="text-xs text-muted-foreground">{t("devices.confirm.audit")}</p>
        <DialogFooter>
          <Button
            variant="outline"
            onClick={() => {
              setChecked(false);
              onCancel();
            }}
          >
            {t("devices.confirm.cancel")}
          </Button>
          <Button
            disabled={!checked}
            onClick={() => {
              setChecked(false);
              onConfirm();
            }}
          >
            {t("devices.confirm.run")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
