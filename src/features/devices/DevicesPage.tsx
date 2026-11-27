import { useTranslation } from "react-i18next";

import { ComingSoon } from "@/components/ComingSoon";

export function DevicesPage() {
  const { t } = useTranslation();
  return <ComingSoon title={t("nav.devices")} description={t("pages.devices")} milestone="M2" />;
}
