import { Network } from "lucide-react";
import { useTranslation } from "react-i18next";
import { NavLink, Outlet } from "react-router";

import { FirstRunNotice } from "@/app/layout/FirstRunNotice";
import { PrivilegeBadge } from "@/app/layout/PrivilegeBadge";
import { UpdateBadge } from "@/app/layout/UpdateBadge";
import { NAV_ITEMS } from "@/app/nav";
import { LanguageSwitcher } from "@/components/LanguageSwitcher";
import { ThemeSwitcher } from "@/components/ThemeSwitcher";
import { useScheduleRunEvents } from "@/lib/schedules";
import { useUpdateEvents } from "@/lib/update";
import { cn } from "@/lib/utils";

/** Main window shell: sidebar navigation, header and the active page. */
export function AppLayout() {
  const { t } = useTranslation();
  useScheduleRunEvents();
  useUpdateEvents();

  return (
    <div className="flex h-screen overflow-hidden bg-background text-foreground">
      <aside className="flex w-56 shrink-0 flex-col border-r bg-sidebar text-sidebar-foreground">
        <div className="flex h-14 items-center gap-2 px-4 font-semibold">
          <Network className="size-5 text-sidebar-primary" />
          {t("app.name")}
        </div>
        <nav aria-label="main" className="flex flex-1 flex-col gap-1 p-2">
          {NAV_ITEMS.map(({ path, labelKey, icon: Icon }) => (
            <NavLink
              key={path}
              to={path}
              end={path === "/"}
              className={({ isActive }) =>
                cn(
                  "flex items-center gap-2 rounded-md px-3 py-2 text-sm transition-colors",
                  isActive
                    ? "bg-sidebar-accent font-medium text-sidebar-accent-foreground"
                    : "text-muted-foreground hover:bg-sidebar-accent/60 hover:text-sidebar-foreground",
                )
              }
            >
              <Icon className="size-4" />
              {t(`nav.${labelKey}`)}
            </NavLink>
          ))}
        </nav>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center justify-between gap-4 border-b px-6">
          <p className="truncate text-sm text-muted-foreground">{t("app.tagline")}</p>
          <div className="flex items-center gap-3">
            <UpdateBadge />
            <PrivilegeBadge />
            <ThemeSwitcher />
            <LanguageSwitcher />
          </div>
        </header>
        <main className="flex-1 overflow-y-auto p-6">
          <Outlet />
        </main>
      </div>

      <FirstRunNotice />
    </div>
  );
}
