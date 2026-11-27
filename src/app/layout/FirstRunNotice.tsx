import { TriangleAlert } from "lucide-react";
import { useTranslation } from "react-i18next";

import { useUiStore } from "@/app/ui-store";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

/**
 * Legal/ethical notice shown until the user confirms it once.
 * It can only be closed via the button, so the acceptance is recorded.
 */
export function FirstRunNotice() {
  const { t } = useTranslation();
  const accepted = useUiStore((s) => s.disclaimerAccepted);
  const accept = useUiStore((s) => s.acceptDisclaimer);

  return (
    <Dialog open={accepted === false}>
      <DialogContent
        showCloseButton={false}
        onEscapeKeyDown={(e) => e.preventDefault()}
        onPointerDownOutside={(e) => e.preventDefault()}
      >
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <TriangleAlert className="size-5 text-amber-500" />
            {t("disclaimer.title")}
          </DialogTitle>
          <DialogDescription>{t("disclaimer.body")}</DialogDescription>
        </DialogHeader>
        <p className="text-sm text-muted-foreground">{t("disclaimer.points")}</p>
        <DialogFooter>
          <Button onClick={() => void accept()}>{t("disclaimer.accept")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
