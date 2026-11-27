import { ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/ui/badge";
import { useAppInfo } from "@/lib/queries";

/** Shows whether the engine runs in standard (no admin) or extended mode. */
export function PrivilegeBadge() {
  const { t } = useTranslation();
  const { data } = useAppInfo();

  if (!data) return null;

  return (
    <Badge variant="outline" title={t("privilegeMode.standardHint")}>
      <ShieldCheck />
      {t(`privilegeMode.${data.privilegeMode}`)}
    </Badge>
  );
}
