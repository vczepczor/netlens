import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ScheduledScans } from "@/features/history/ScheduledScans";
import i18n from "@/i18n";
import { commands, type Schedule } from "@/lib/bindings";

vi.mock("@/lib/bindings", () => ({
  commands: {
    listSchedules: vi.fn(),
    saveSchedule: vi.fn(),
    setScheduleEnabled: vi.fn(),
    deleteSchedule: vi.fn().mockResolvedValue(true),
    runScheduleNow: vi.fn().mockResolvedValue(null),
    suggestedTargets: vi.fn(),
  },
}));

const NIGHTLY: Schedule = {
  id: 1,
  settings: {
    name: "Home – nightly",
    target: "192.168.1.0/24",
    kind: "discoveryAndPorts",
    portProfile: { kind: "common" },
    rule: { kind: "weekly", weekday: 0, hour: 2, minute: 30 },
    enabled: true,
  },
  nextRunMs: 1_700_000_000_000,
  lastRunMs: 1_699_000_000_000,
  lastStatus: "failed",
  lastScanId: 12,
  lastError: { code: "scheduler.public_target", message: "scheduled scans are limited to local networks" },
};

function renderCard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <ScheduledScans />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("ScheduledScans", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
    vi.mocked(commands.listSchedules).mockReset().mockResolvedValue([NIGHTLY]);
    vi.mocked(commands.saveSchedule).mockReset().mockResolvedValue(NIGHTLY);
    vi.mocked(commands.setScheduleEnabled).mockReset().mockResolvedValue(NIGHTLY);
    vi.mocked(commands.runScheduleNow).mockClear();
    vi.mocked(commands.suggestedTargets).mockResolvedValue([
      { cidr: "192.168.33.0/24", interface: "Ethernet", address: "192.168.33.5", isDefault: true, isLocal: true },
      { cidr: "100.64.0.0/24", interface: "VPN", address: "100.64.0.2", isDefault: false, isLocal: false },
    ]);
  });

  it("lists schedules with repetition, status and the last error", async () => {
    renderCard();
    const row = await screen.findByTestId("schedule-1");
    expect(within(row).getByText("Home – nightly")).toBeInTheDocument();
    expect(within(row).getByText(/Devices \+ ports · Monday at 02:30/)).toBeInTheDocument();
    expect(within(row).queryByText(/\+ UDP/)).not.toBeInTheDocument();
    expect(within(row).getByText("Failed")).toBeInTheDocument();
    expect(within(row).getByText(/Only local networks can be scheduled/)).toBeInTheDocument();
    expect(within(row).getByRole("link", { name: "Show changes" })).toHaveAttribute(
      "href",
      "/history/12?tab=changes",
    );
  });

  it("runs a schedule now and toggles it", async () => {
    renderCard();
    const row = await screen.findByTestId("schedule-1");
    await userEvent.click(within(row).getByRole("button", { name: "Run now" }));
    expect(commands.runScheduleNow).toHaveBeenCalledWith(1);
    await userEvent.click(within(row).getByRole("checkbox"));
    expect(commands.setScheduleEnabled).toHaveBeenCalledWith(1, false);
  });

  it("creates a schedule for the main local subnet", async () => {
    vi.mocked(commands.listSchedules).mockResolvedValue([]);
    renderCard();
    expect(await screen.findByText(/No schedules yet/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "New schedule" }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Name"), "Nightly");
    expect(await within(dialog).findByDisplayValue("192.168.33.0/24")).toBeInTheDocument();
    await userEvent.selectOptions(within(dialog).getByLabelText("Repeat"), "interval");
    const hours = within(dialog).getByLabelText("Interval (hours)");
    await userEvent.clear(hours);
    await userEvent.type(hours, "6");
    await userEvent.click(within(dialog).getByLabelText(/Also UDP services/));
    await userEvent.click(within(dialog).getByRole("button", { name: "Save" }));

    expect(commands.saveSchedule).toHaveBeenCalledWith(null, {
      name: "Nightly",
      target: "192.168.33.0/24",
      kind: "discoveryAndPorts",
      portProfile: { kind: "common" },
      udp: true,
      rule: { kind: "interval", hours: 6 },
      enabled: true,
    });
  });

  it("shows a backend validation error in the form", async () => {
    vi.mocked(commands.saveSchedule).mockRejectedValue({
      code: "scheduler.public_target",
      message: "scheduled scans are limited to local networks",
    });
    renderCard();
    await userEvent.click(await screen.findByRole("button", { name: "New schedule" }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Name"), "Public");
    const target = within(dialog).getByLabelText("Range");
    await userEvent.clear(target);
    await userEvent.type(target, "8.8.8.8");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent(/Only local networks can be scheduled/);
  });

  it("marks schedules that also ask UDP services", async () => {
    vi.mocked(commands.listSchedules).mockResolvedValue([{ ...NIGHTLY, settings: { ...NIGHTLY.settings, udp: true } }]);
    renderCard();
    const row = await screen.findByTestId("schedule-1");
    expect(within(row).getByText(/Devices \+ ports \+ UDP · Monday at 02:30/)).toBeInTheDocument();
  });
});
