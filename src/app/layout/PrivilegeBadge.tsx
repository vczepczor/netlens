import { ShieldCheck, ShieldPlus } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { Badge } from "@/components/ui/badge";
import { EXTENDED_MODE_ANCHOR } from "@/lib/privilege";
import { useAppInfo } from "@/lib/queries";

/** Shows whether the engine runs in standard or extended mode; opens the explanation in Settings. */
export function PrivilegeBadge() {
  const { t } = useTranslation();
  const { data } = useAppInfo();

  if (!data) return null;

  const extended = data.privilegeMode === "extended";
  const Icon = extended ? ShieldPlus : ShieldCheck;

  return (
    <Badge variant={extended ? "default" : "outline"} asChild>
      <Link
        to={{ pathname: "/settings", hash: EXTENDED_MODE_ANCHOR }}
        title={t(extended ? "privilegeMode.extendedHint" : "privilegeMode.standardHint")}
      >
        <Icon />
        {t(`privilegeMode.${data.privilegeMode}`)}
      </Link>
    </Badge>
  );
}
