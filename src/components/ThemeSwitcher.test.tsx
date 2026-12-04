import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { useUiStore } from "@/app/ui-store";
import { ThemeSwitcher } from "@/components/ThemeSwitcher";
import i18n from "@/i18n";
import { saveSetting } from "@/lib/settings";

vi.mock("@/lib/settings", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/settings")>()),
  saveSetting: vi.fn().mockResolvedValue(undefined),
}));

describe("ThemeSwitcher", () => {
  beforeEach(async () => {
    vi.mocked(saveSetting).mockClear();
    useUiStore.setState({ theme: "system", resolvedTheme: "light" });
    await i18n.changeLanguage("en");
  });

  afterEach(() => {
    document.documentElement.classList.remove("dark");
    localStorage.clear();
  });

  it("switches the whole page to dark and saves the choice", async () => {
    const user = userEvent.setup();
    render(<ThemeSwitcher />);
    expect(screen.getByRole("button", { name: "Follow the system" })).toHaveAttribute("aria-pressed", "true");

    await user.click(screen.getByRole("button", { name: "Dark" }));

    expect(document.documentElement).toHaveClass("dark");
    expect(useUiStore.getState().resolvedTheme).toBe("dark");
    expect(screen.getByRole("button", { name: "Dark" })).toHaveAttribute("aria-pressed", "true");
    expect(saveSetting).toHaveBeenCalledWith("theme", "dark");

    await user.click(screen.getByRole("button", { name: "Light" }));
    expect(document.documentElement).not.toHaveClass("dark");
    expect(saveSetting).toHaveBeenLastCalledWith("theme", "light");
  });

  it("follows the system when asked (jsdom reports light)", async () => {
    useUiStore.setState({ theme: "dark", resolvedTheme: "dark" });
    document.documentElement.classList.add("dark");
    const user = userEvent.setup();
    render(<ThemeSwitcher />);

    await user.click(screen.getByRole("button", { name: "Follow the system" }));
    expect(document.documentElement).not.toHaveClass("dark");
    expect(saveSetting).toHaveBeenCalledWith("theme", "system");
  });
});
