import { ArrowUpCircle } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router";

import { Badge } from "@/components/ui/badge";
import { UPDATES_ANCHOR, usePendingUpdate } from "@/lib/update";

/** Appears in the header when a newer version can be installed; opens Settings → Updates. */
export function UpdateBadge() {
  const { t } = useTranslation();
  const { data } = usePendingUpdate();

  if (!data) return null;

  return (
    <Badge asChild>
      <Link to={{ pathname: "/settings", hash: UPDATES_ANCHOR }} title={t("updates.badgeHint")}>
        <ArrowUpCircle />
        {t("updates.badge", { version: data.version })}
      </Link>
    </Badge>
  );
}
