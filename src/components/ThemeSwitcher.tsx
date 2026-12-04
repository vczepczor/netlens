import { Monitor, Moon, Sun, type LucideIcon } from "lucide-react";
import { useTranslation } from "react-i18next";

import { useUiStore } from "@/app/ui-store";
import { Button } from "@/components/ui/button";
import { THEME_PREFERENCES, type ThemePreference } from "@/lib/theme";

const ICONS: Record<ThemePreference, LucideIcon> = {
  system: Monitor,
  light: Sun,
  dark: Moon,
};

/** Segmented system/light/dark toggle. Persists the choice via the settings store. */
export function ThemeSwitcher() {
  const { t } = useTranslation();
  const theme = useUiStore((s) => s.theme);
  const setTheme = useUiStore((s) => s.setTheme);

  return (
    <div role="group" aria-label={t("header.theme")} className="flex gap-1">
      {THEME_PREFERENCES.map((option) => {
        const Icon = ICONS[option];
        return (
          <Button
            key={option}
            size="icon-sm"
            variant={option === theme ? "secondary" : "ghost"}
            aria-pressed={option === theme}
            aria-label={t(`theme.${option}`)}
            title={t(`theme.${option}`)}
            onClick={() => void setTheme(option)}
          >
            <Icon />
          </Button>
        );
      })}
    </div>
  );
}
