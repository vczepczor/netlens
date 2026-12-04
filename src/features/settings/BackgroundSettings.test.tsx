import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { BackgroundSettings } from "@/features/settings/BackgroundSettings";
import i18n from "@/i18n";
import { commands } from "@/lib/bindings";
import { loadSettings, saveSetting } from "@/lib/settings";

vi.mock("@/lib/bindings", () => ({
  commands: { getAutostart: vi.fn(), setAutostart: vi.fn() },
}));
vi.mock("@/lib/settings", () => ({
  loadSettings: vi.fn(),
  saveSetting: vi.fn().mockResolvedValue(undefined),
}));

function renderCard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <BackgroundSettings />
    </QueryClientProvider>,
  );
}

describe("BackgroundSettings", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
    vi.mocked(saveSetting).mockClear();
    vi.mocked(commands.getAutostart).mockReset().mockResolvedValue(false);
    vi.mocked(commands.setAutostart).mockReset().mockResolvedValue(true);
    vi.mocked(loadSettings).mockResolvedValue({
      language: "en",
      theme: "system",
      disclaimerAccepted: true,
      cveOnlineLookup: true,
      nvdApiKey: "",
      hideOnClose: true,
      autoUpdateCheck: true,
      alerts: { enabled: true, newDevices: true, newPorts: true, findings: true, failures: true },
    });
  });

  it("turns autostart on through the backend", async () => {
    const user = userEvent.setup();
    renderCard();
    const toggle = await screen.findByRole("checkbox", { name: "Start NetScope when I sign in" });
    await vi.waitFor(() => expect(toggle).toBeEnabled());
    expect(toggle).not.toBeChecked();
    await user.click(toggle);
    expect(commands.setAutostart).toHaveBeenCalledWith(true);
    await vi.waitFor(() => expect(toggle).toBeChecked());
  });

  it("saves the hide-on-close preference", async () => {
    const user = userEvent.setup();
    renderCard();
    const toggle = await screen.findByRole("checkbox", { name: /Keep NetScope running in the tray/ });
    await vi.waitFor(() => expect(toggle).toBeEnabled());
    expect(toggle).toBeChecked();
    await user.click(toggle);
    expect(saveSetting).toHaveBeenCalledWith("hideOnClose", false);
  });

  it("shows an autostart error", async () => {
    vi.mocked(commands.getAutostart).mockRejectedValue({ code: "autostart.failed", message: "x" });
    renderCard();
    expect(await screen.findByRole("alert")).toHaveTextContent("Starting at sign-in could not be changed.");
  });
});
