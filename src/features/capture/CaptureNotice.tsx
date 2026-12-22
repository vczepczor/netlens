import { useState } from "react";
import { Loader2, ShieldAlert } from "lucide-react";
import { useTranslation } from "react-i18next";

import { ErrorAlert } from "@/components/ErrorAlert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { useCaptureStore } from "@/lib/capture";

/** Shown until the user confirms (stored and audited by the backend). */
export function CaptureNotice() {
  const { t } = useTranslation();
  const acceptNotice = useCaptureStore((s) => s.acceptNotice);
  const [understood, setUnderstood] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function accept() {
    setBusy(true);
    setError(null);
    try {
      await acceptNotice();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="max-w-2xl">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldAlert className="size-5 text-amber-600 dark:text-amber-400" />
          {t("capture.notice.title")}
        </CardTitle>
        <CardDescription>{t("capture.notice.intro")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <ul className="list-disc space-y-1.5 pl-5">
          <li>{t("capture.notice.permission")}</li>
          <li>{t("capture.notice.privateData")}</li>
          <li>{t("capture.notice.memoryOnly")}</li>
          <li>{t("capture.notice.promiscuous")}</li>
          <li>{t("capture.notice.monitor")}</li>
          <li>{t("capture.notice.noDecryption")}</li>
        </ul>
        <div className="flex items-start gap-2 pt-2">
          <Checkbox
            id="capture-understood"
            checked={understood}
            onCheckedChange={(v) => setUnderstood(v === true)}
          />
          <Label htmlFor="capture-understood" className="leading-snug">
            {t("capture.notice.confirm")}
          </Label>
        </div>
        {error != null && <ErrorAlert error={error} />}
      </CardContent>
      <CardFooter>
        <Button onClick={() => void accept()} disabled={!understood || busy}>
          {busy && <Loader2 className="animate-spin" />}
          {t("capture.notice.continue")}
        </Button>
      </CardFooter>
    </Card>
  );
}
