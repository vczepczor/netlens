import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { NotificationSettings } from "@/features/settings/NotificationSettings";
import i18n from "@/i18n";
import { commands } from "@/lib/bindings";
import { loadSettings, saveSetting } from "@/lib/settings";

vi.mock("@/lib/bindings", () => ({
  commands: { sendTestNotification: vi.fn() },
}));
vi.mock("@/lib/settings", () => ({
  DEFAULT_ALERTS: { enabled: true, newDevices: true, newPorts: true, findings: true, failures: true },
  loadSettings: vi.fn(),
  saveSetting: vi.fn().mockResolvedValue(undefined),
}));

const ALL_ON = { enabled: true, newDevices: true, newPorts: true, findings: true, failures: true };

function renderCard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <NotificationSettings />
    </QueryClientProvider>,
  );
}

describe("NotificationSettings", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
    vi.mocked(saveSetting).mockClear();
    vi.mocked(commands.sendTestNotification).mockReset().mockResolvedValue(null);
    vi.mocked(loadSettings).mockResolvedValue({
      language: "en",
      theme: "system",
      disclaimerAccepted: true,
      cveOnlineLookup: true,
      nvdApiKey: "",
      hideOnClose: true,
      autoUpdateCheck: true,
      alerts: { ...ALL_ON, newDevices: false },
    });
  });

  it("saves one alert type and keeps the others", async () => {
    const user = userEvent.setup();
    renderCard();
    const devices = await screen.findByRole("checkbox", { name: "New devices on the network" });
    await vi.waitFor(() => expect(devices).toBeEnabled());
    expect(devices).not.toBeChecked();
    await user.click(devices);
    expect(saveSetting).toHaveBeenCalledWith("alerts", ALL_ON);
  });

  it("disables the types when notifications are off", async () => {
    vi.mocked(loadSettings).mockResolvedValue({
      language: "en",
      theme: "system",
      disclaimerAccepted: true,
      cveOnlineLookup: true,
      nvdApiKey: "",
      hideOnClose: true,
      autoUpdateCheck: true,
      alerts: { ...ALL_ON, enabled: false },
    });
    renderCard();
    const master = await screen.findByRole("checkbox", { name: /Show notifications/ });
    await vi.waitFor(() => expect(master).not.toBeChecked());
    expect(screen.getByRole("checkbox", { name: "New serious security findings" })).toBeDisabled();
  });

  it("sends a test notification and shows errors", async () => {
    const user = userEvent.setup();
    renderCard();
    await user.click(await screen.findByRole("button", { name: /Send a test notification/ }));
    expect(await screen.findByText("Sent")).toBeInTheDocument();

    vi.mocked(commands.sendTestNotification).mockRejectedValue({ code: "notification.failed", message: "x" });
    await user.click(screen.getByRole("button", { name: /Send a test notification/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The system notification could not be shown.");
  });
});
