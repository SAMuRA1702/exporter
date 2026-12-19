import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";

import App from "../../App";
import type {
  DiscoveredPeer,
  InitialStateResponse,
  LinmoveApi,
  MigrationPlan,
  PairingStatusEvent,
  PendingOnlinePlan,
  ResumeOnlineResult,
  RollbackSessionResponse,
  SystemLayerResult,
  TransactionSummary,
  UnlistenFn,
} from "../../api/tauri";
import en from "../../i18n/en.json";
import ru from "../../i18n/ru.json";

function makeInitialState(
  overrides: Partial<InitialStateResponse> = {},
): InitialStateResponse {
  return {
    profile: {
      hostname: "fedora-new",
      username: "alex",
      home_dir: "/home/alex",
      distro_id: "fedora",
      version_codename: null,
      distro_family: "fedora_dnf",
      de: { kde_plasma: { major: 6 } },
      free_bytes: 256 * 1024 * 1024 * 1024,
      packages: ["git", "curl"],
      aur_packages: [],
      flatpaks: [],
      appimages: [],
      snaps: [],
      printers: [],
      gpus: [],
      secure_boot: false,
      keyring_backend: "k_wallet",
      firewall: { status: "open" },
      hosts_entries: [],
      home_entries: [],
      has_libfuse2: true,
      has_snapd: false,
    },
    firewall: { status: "open" },
    elevation_mode: "pkexec_helper",
    is_appimage: false,
    transactions: [],
    pending_online: [],
    active_session_id: null,
    current_plan: null,
    state_dir: "/home/alex/.local/state/linmove",
    ...overrides,
  };
}

function makeSamplePlan(sessionId = "sess-001"): MigrationPlan {
  return {
    session_id: sessionId,
    sender_username: "oldalex",
    receiver_username: "alex",
    items: [],
    de_transfer: {
      enabled_by_default: true,
      compatible: true,
      reason: "KDE Plasma 6 -> 6",
      items: [],
      apply_on_next_login: true,
    },
    include_keyring: false,
    keyring_warning: null,
    flatpaks: [],
    heavy_flatpaks: [],
    appimages: [],
    snaps: [],
    system_ops: {
      session_id: sessionId,
      distro_family: "fedora_dnf",
      target_username: "alex",
      install_packages: [],
      install_snaps: [],
      hosts_entries: [],
      cups_printers: [],
      add_groups: [],
      enable_ntsync: false,
      set_vm_max_map_count: false,
      wifi_powersave_disable: false,
      dns_servers: [],
      install_gpu_driver: null,
    },
    hardware_recommendations: [],
    running_app_warnings: [],
    total_selected_bytes: 0,
    backup_estimate_bytes: 0,
  };
}

interface MockApiHarness {
  api: LinmoveApi;
  emitPeer: (peer: DiscoveredPeer) => void;
  emitPairingStatus: (event: PairingStatusEvent) => void;
  emitPlanReady: (plan: MigrationPlan) => void;
}

function createMockApi(
  initialState: InitialStateResponse,
  overrides: Partial<LinmoveApi> = {},
): MockApiHarness {
  let peerListener: ((peer: DiscoveredPeer) => void) | null = null;
  let pairingListener: ((event: PairingStatusEvent) => void) | null = null;
  let planListener: ((plan: MigrationPlan) => void) | null = null;
  const noopUnlisten: UnlistenFn = () => {};

  const api: LinmoveApi = {
    getInitialState: vi.fn(async () => initialState),
    startDiscovery: vi.fn(async () => {}),
    stopDiscovery: vi.fn(async () => {}),
    connectManualIp: vi.fn(async (addr: string) => {
      const normalized = addr.includes(":") ? addr : `${addr}:41791`;
      const peer: DiscoveredPeer = {
        instance_id: `manual-${normalized}`,
        hostname: normalized.split(":")[0] ?? normalized,
        role: "receiver",
        distro: "unknown",
        de: "unknown",
        free_gb: 0,
        addr: normalized,
        source: "manual",
      };
      peerListener?.(peer);
      return peer;
    }),
    startPairing: vi.fn(async (role, peerAddr): Promise<PairingStatusEvent> => {
      if (role === "receiver") {
        return {
          status: "awaiting_peer",
          role: "receiver",
          session_id: null,
          pin: "739204",
          remaining_attempts: 5,
          expires_in_secs: 300,
          peer_hostname: null,
          message: "Share this 6-digit PIN with the Sender.",
        };
      }
      return {
        status: "awaiting_pin",
        role: "sender",
        session_id: null,
        pin: null,
        remaining_attempts: null,
        expires_in_secs: null,
        peer_hostname: peerAddr ?? "192.168.1.42",
        message: "Enter the 6-digit PIN displayed on the Receiver.",
      };
    }),
    submitPin: vi.fn(async (): Promise<PairingStatusEvent> => ({
      status: "paired",
      role: "sender",
      session_id: "sess-paired",
      pin: null,
      remaining_attempts: null,
      expires_in_secs: null,
      peer_hostname: "fedora-new",
      message: "Secure TLS 1.3 pairing established.",
    })),
    getMigrationPlan: vi.fn(async () => makeSamplePlan("sess-paired")),
    closeRunningApps: vi.fn(async () => ({ terminated_pids: [], remaining: [] })),
    submitPlanToReceiver: vi.fn(async () => {}),
    confirmAndStartTransfer: vi.fn(async () => {}),
    rejectTransfer: vi.fn(async () => {}),
    pauseTransfer: vi.fn(async () => {}),
    resumeTransfer: vi.fn(async () => {}),
    executeSystemLayer: vi.fn(async (): Promise<SystemLayerResult> => ({
      mode: "pkexec_helper",
      applied: true,
      script_path: null,
      message: "ok",
      warnings: [],
    })),
    rollbackSession: vi.fn(async (sessionId, dryRun): Promise<RollbackSessionResponse> => ({
      user_report: {
        session_id: sessionId,
        dry_run: dryRun,
        restored_files: ["/home/alex/.bashrc"],
        removed_files: [],
        skipped_missing_files: [],
        dconf_restored: false,
        uninstalled_flatpaks: [],
        system_rollback_needed: true,
        warnings: [],
      },
      system_rolled_back: false,
      manual_command: `sudo /usr/libexec/linmove-helper --rollback ${sessionId}`,
      system_error: "Polkit agent unavailable",
      rollback_script_path: "/home/alex/linmove-rollback.sh",
    })),
    resumeOnlineSession: vi.fn(async (sessionId): Promise<ResumeOnlineResult> => ({
      session_id: sessionId,
      flatpaks_installed: ["org.telegram.desktop"],
      system_layer: null,
      completed: true,
      logs: ["Installed org.telegram.desktop"],
    })),
    onDiscoveryPeer: vi.fn(async (handler) => {
      peerListener = handler;
      return noopUnlisten;
    }),
    onPairingStatus: vi.fn(async (handler) => {
      pairingListener = handler;
      return noopUnlisten;
    }),
    onPlanReady: vi.fn(async (handler) => {
      planListener = handler;
      return noopUnlisten;
    }),
    onTransferProgress: vi.fn(async () => noopUnlisten),
    onTransferLog: vi.fn(async () => noopUnlisten),
    onTransferDone: vi.fn(async () => noopUnlisten),
    ...overrides,
  };

  return {
    api,
    emitPeer: (peer) => peerListener?.(peer),
    emitPairingStatus: (event) => pairingListener?.(event),
    emitPlanReady: (plan) => planListener?.(plan),
  };
}

function extractPlaceholders(value: string): string[] {
  return [...value.matchAll(/\{(\w+)\}/g)].map((m) => m[1] ?? "").sort();
}

describe("i18n RU/EN parity and runtime switching", () => {
  test("ru.json and en.json have identical keys, non-empty values, and matching placeholders", () => {
    const ruKeys = Object.keys(ru).sort();
    const enKeys = Object.keys(en).sort();
    expect(ruKeys).toEqual(enKeys);

    const ruMap = ru as Record<string, string>;
    const enMap = en as Record<string, string>;
    for (const key of ruKeys) {
      expect(ruMap[key]?.trim().length, `ru key ${key} is empty`).toBeGreaterThan(0);
      expect(enMap[key]?.trim().length, `en key ${key} is empty`).toBeGreaterThan(0);
      expect(extractPlaceholders(enMap[key] ?? ""), `placeholders differ for ${key}`).toEqual(
        extractPlaceholders(ruMap[key] ?? ""),
      );
    }
  });

  test("defaults to Russian and toggles labels to English without reload", async () => {
    const user = userEvent.setup();
    const { api } = createMockApi(makeInitialState());

    render(<App api={api} />);

    expect(
      await screen.findByText("Отправить данные (Старый ноутбук)"),
    ).toBeInTheDocument();
    expect(screen.getByText("Принять данные (Новый ноутбук)")).toBeInTheDocument();

    const enButton = screen.getByRole("button", { name: "EN" });
    await user.click(enButton);

    expect(screen.getByText("Send data (Old laptop)")).toBeInTheDocument();
    expect(screen.getByText("Receive data (New laptop)")).toBeInTheDocument();

    const ruButton = screen.getByRole("button", { name: "RU" });
    await user.click(ruButton);

    expect(
      screen.getByText("Отправить данные (Старый ноутбук)"),
    ).toBeInTheDocument();
  });
});

describe("Screen 1: Role, Discovery, Firewall & Recovery Banners", () => {
  test("shows firewall warning banner with exact firewall-cmd command when Receiver is blocked", async () => {
    const user = userEvent.setup();
    const fixCommand =
      "sudo firewall-cmd --permanent --add-port=41790/udp --add-port=41791/tcp && sudo firewall-cmd --reload";
    const writeText = vi.fn(async () => {});
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    const { api } = createMockApi(
      makeInitialState({
        firewall: {
          status: "blocked",
          backend: "firewalld",
          missing_ports: ["41790/udp", "41791/tcp"],
          fix_command: fixCommand,
        },
      }),
    );

    render(<App api={api} />);

    await user.click(
      await screen.findByRole("button", { name: /Принять данные/i }),
    );

    const banner = await screen.findByRole("alert");
    expect(within(banner).getByText(/firewalld/i)).toBeInTheDocument();
    expect(within(banner).getByText("41790/udp")).toBeInTheDocument();
    expect(within(banner).getByText("41791/tcp")).toBeInTheDocument();
    expect(within(banner).getByText(fixCommand)).toBeInTheDocument();

    await user.click(within(banner).getByRole("button", { name: /Скопировать/i }));
    expect(writeText).toHaveBeenCalledWith(fixCommand);
  });

  test("shows ufw command verbatim when ufw firewall is blocked and hides banner when open", async () => {
    const user = userEvent.setup();
    const ufwCommand = "sudo ufw allow 41790/udp && sudo ufw allow 41791/tcp";
    const { api: blockedApi } = createMockApi(
      makeInitialState({
        firewall: {
          status: "blocked",
          backend: "ufw",
          missing_ports: ["41790/udp", "41791/tcp"],
          fix_command: ufwCommand,
        },
      }),
    );

    const { unmount } = render(<App api={blockedApi} />);
    await user.click(
      await screen.findByRole("button", { name: /Принять данные/i }),
    );
    expect(await screen.findByText(ufwCommand)).toBeInTheDocument();
    unmount();

    const { api: openApi } = createMockApi(
      makeInitialState({ firewall: { status: "open" } }),
    );
    render(<App api={openApi} />);
    await user.click(
      await screen.findByRole("button", { name: /Принять данные/i }),
    );
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  test("hides conditional recovery cards when no interrupted session, pending online, or transactions exist", async () => {
    const { api } = createMockApi(makeInitialState());
    render(<App api={api} />);

    await screen.findByText("Отправить данные (Старый ноутбук)");

    expect(
      screen.queryByRole("button", { name: /Продолжить прерванный переезд/i }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Доустановить приложения/i }),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Откатить предыдущий переезд/i }),
    ).not.toBeInTheDocument();
  });

  test("shows conditional recovery cards for interrupted session, pending online, and transactions", async () => {
    const user = userEvent.setup();
    const pending: PendingOnlinePlan = {
      session_id: "sess-offline-42",
      created_at_secs: 1_730_000_000,
      flatpaks: [
        {
          id: "org.telegram.desktop",
          scope: "user",
          data_bytes: 200 * 1024 * 1024,
        },
      ],
      system_ops: makeSamplePlan("sess-offline-42").system_ops,
    };
    const tx: TransactionSummary = {
      session_id: "sess-prev-07",
      created_at_secs: 1_729_000_000,
      user_home: "/home/alex",
      backup_count: 12,
      installed_flatpak_count: 3,
      has_dconf_snapshot: true,
      has_system_journal: true,
      has_appimage_rollback_script: false,
    };

    const { api } = createMockApi(
      makeInitialState({
        active_session_id: "sess-resume-99",
        pending_online: [pending],
        transactions: [tx],
      }),
    );

    render(<App api={api} />);

    expect(
      await screen.findByRole("button", { name: /Продолжить прерванный переезд/i }),
    ).toBeInTheDocument();
    const pendingBtn = screen.getByRole("button", {
      name: /Доустановить приложения/i,
    });
    const rollbackBtn = screen.getByRole("button", {
      name: /Откатить предыдущий переезд/i,
    });
    expect(pendingBtn).toBeInTheDocument();
    expect(rollbackBtn).toBeInTheDocument();

    // Open pending-online modal and trigger resume_online_session
    await user.click(pendingBtn);
    const pendingDialog = await screen.findByRole("dialog");
    expect(within(pendingDialog).getByText("sess-offline-42")).toBeInTheDocument();
    await user.click(within(pendingDialog).getByRole("button", { name: /Запустить/i }));
    await waitFor(() => {
      expect(api.resumeOnlineSession).toHaveBeenCalledWith("sess-offline-42");
    });
    expect(
      await within(pendingDialog).findByText(/org\.telegram\.desktop/),
    ).toBeInTheDocument();
    const closeButtons = within(pendingDialog).getAllByRole("button", {
      name: /Закрыть/i,
    });
    await user.click(closeButtons[closeButtons.length - 1]!);

    // Open rollback modal and trigger rollback_session
    await user.click(rollbackBtn);
    const rollbackDialog = await screen.findByRole("dialog");
    expect(within(rollbackDialog).getByText("sess-prev-07")).toBeInTheDocument();
    await user.click(within(rollbackDialog).getByRole("button", { name: /Откатить/i }));
    await waitFor(() => {
      expect(api.rollbackSession).toHaveBeenCalledWith("sess-prev-07", false);
    });
    expect(
      await within(rollbackDialog).findByText(
        "sudo /usr/libexec/linmove-helper --rollback sess-prev-07",
      ),
    ).toBeInTheDocument();
  });

  test("renders live LAN peer cards and validates manual IP modal", async () => {
    const user = userEvent.setup();
    const { api, emitPeer } = createMockApi(makeInitialState());

    render(<App api={api} />);

    await user.click(
      await screen.findByRole("button", { name: /Отправить данные/i }),
    );
    await waitFor(() => {
      expect(api.startDiscovery).toHaveBeenCalledWith("sender");
    });

    emitPeer({
      instance_id: "peer-1",
      hostname: "thinkpad-x1",
      role: "receiver",
      distro: "fedora",
      de: "kde_plasma_6",
      free_gb: 412,
      addr: "192.168.1.25:41791",
      source: "mdns",
    });

    const peerButton = await screen.findByRole("button", { name: /thinkpad-x1/i });
    expect(within(peerButton).getByText("192.168.1.25:41791")).toBeInTheDocument();
    expect(within(peerButton).getByText("fedora")).toBeInTheDocument();
    expect(within(peerButton).getByText("KDE Plasma 6")).toBeInTheDocument();
    expect(within(peerButton).getByText(/412/)).toBeInTheDocument();

    // Open manual IP modal
    await user.click(
      screen.getByRole("button", { name: /Подключиться по IP вручную/i }),
    );
    const dialog = await screen.findByRole("dialog");
    const ipInput = within(dialog).getByLabelText(/IP-адрес/i);
    const connectBtn = within(dialog).getByRole("button", { name: /Подключиться$/i });

    await user.type(ipInput, "not-an-ip");
    expect(connectBtn).toBeDisabled();

    await user.clear(ipInput);
    await user.type(ipInput, "192.168.1.88:41791");
    expect(connectBtn).toBeEnabled();
    await user.click(connectBtn);

    await waitFor(() => {
      expect(api.connectManualIp).toHaveBeenCalledWith("192.168.1.88:41791");
    });
    expect(await screen.findByText("192.168.1.88:41791")).toBeInTheDocument();
  });
});

describe("Screen 2: Pairing PIN (Sender & Receiver)", () => {
  test("Sender validates strictly 6 ASCII digits before enabling submit and transitions to step 3 on paired", async () => {
    const user = userEvent.setup();
    const { api, emitPeer } = createMockApi(makeInitialState());

    render(<App api={api} />);

    await user.click(
      await screen.findByRole("button", { name: /Отправить данные/i }),
    );
    await waitFor(() => {
      expect(api.onDiscoveryPeer).toHaveBeenCalled();
    });

    emitPeer({
      instance_id: "peer-1",
      hostname: "new-laptop",
      role: "receiver",
      distro: "ubuntu",
      de: "gnome",
      free_gb: 500,
      addr: "192.168.1.42:41791",
      source: "udp_broadcast",
    });

    await user.click(await screen.findByText("new-laptop"));

    const pinInput = await screen.findByLabelText(/PIN-код/i);
    const submitBtn = screen.getByRole("button", { name: /Подтвердить PIN/i });

    expect(submitBtn).toBeDisabled();

    await user.type(pinInput, "12345");
    expect(submitBtn).toBeDisabled();

    await user.clear(pinInput);
    await user.type(pinInput, "12a456");
    expect(submitBtn).toBeDisabled();

    await user.clear(pinInput);
    await user.type(pinInput, "١٢٣٤٥٦");
    expect(submitBtn).toBeDisabled();

    await user.clear(pinInput);
    await user.type(pinInput, "482910");
    expect(submitBtn).toBeEnabled();

    await user.click(submitBtn);
    await waitFor(() => {
      expect(api.submitPin).toHaveBeenCalledWith("482910");
    });

    // Transitions cleanly to Step 3 PlanScreen once paired
    expect(
      await screen.findByTestId("plan-screen"),
    ).toBeInTheDocument();
  });

  test("Sender surfaces retry error feedback when submit_pin rejects", async () => {
    const user = userEvent.setup();
    const { api, emitPeer, emitPairingStatus } = createMockApi(
      makeInitialState(),
      {
        submitPin: vi.fn(async () => {
          throw new Error("Incorrect PIN. 4 attempt(s) remaining.");
        }),
      },
    );

    render(<App api={api} />);

    await user.click(
      await screen.findByRole("button", { name: /Отправить данные/i }),
    );
    await waitFor(() => {
      expect(api.onDiscoveryPeer).toHaveBeenCalled();
    });

    emitPeer({
      instance_id: "peer-1",
      hostname: "new-laptop",
      role: "receiver",
      distro: "ubuntu",
      de: "gnome",
      free_gb: 500,
      addr: "192.168.1.42:41791",
      source: "mdns",
    });

    await user.click(await screen.findByText("new-laptop"));
    const pinInput = await screen.findByLabelText(/PIN-код/i);
    await user.type(pinInput, "111222");
    await user.click(screen.getByRole("button", { name: /Подтвердить PIN/i }));

    expect(
      await screen.findByText(/Incorrect PIN\. 4 attempt\(s\) remaining\./),
    ).toBeInTheDocument();

    emitPairingStatus({
      status: "retry_required",
      role: "sender",
      session_id: null,
      pin: null,
      remaining_attempts: 4,
      expires_in_secs: null,
      peer_hostname: null,
      message: "Retry pairing with the displayed PIN.",
    });

    expect(await screen.findByTestId("remaining-attempts")).toHaveTextContent(
      "4",
    );
  });

  test("Receiver displays large 6-digit PIN, TTL countdown, attempts counter, and awaiting_peer status", async () => {
    const user = userEvent.setup();
    const { api } = createMockApi(makeInitialState());

    render(<App api={api} />);

    await user.click(
      await screen.findByRole("button", { name: /Принять данные/i }),
    );
    await user.click(
      await screen.findByRole("button", { name: /Показать код сопряжения/i }),
    );

    await waitFor(() => {
      expect(api.startPairing).toHaveBeenCalledWith("receiver", null);
    });

    expect(await screen.findByTestId("pairing-pin")).toHaveTextContent("739204");
    expect(screen.getByText("05:00")).toBeInTheDocument();
    expect(screen.getByTestId("remaining-attempts")).toHaveTextContent("5");
    expect(screen.getByText(/Ожидание старого ноутбука/i)).toBeInTheDocument();
  });

  test("passes persisted interrupted active_session_id through submitPin on Sender after restart", async () => {
    const user = userEvent.setup();
    const { api, emitPeer } = createMockApi(
      makeInitialState({
        active_session_id: "sess-persisted-77",
        current_plan: null,
      }),
    );

    render(<App api={api} />);

    // Clicking interrupted recovery banner keeps user ready to pair with resumeSessionId
    await user.click(
      await screen.findByRole("button", { name: /Продолжить прерванный переезд/i }),
    );

    await user.click(
      await screen.findByRole("button", { name: /Отправить данные/i }),
    );
    await waitFor(() => {
      expect(api.onDiscoveryPeer).toHaveBeenCalled();
    });

    emitPeer({
      instance_id: "peer-1",
      hostname: "new-laptop",
      role: "receiver",
      distro: "ubuntu",
      de: "gnome",
      free_gb: 500,
      addr: "192.168.1.42:41791",
      source: "mdns",
    });

    await user.click(await screen.findByText("new-laptop"));
    await waitFor(() => {
      expect(api.startPairing).toHaveBeenCalledWith(
        "sender",
        "192.168.1.42:41791",
        "sess-persisted-77",
      );
    });

    const pinInput = await screen.findByLabelText(/PIN-код/i);
    await user.type(pinInput, "482910");
    await user.click(screen.getByRole("button", { name: /Подтвердить PIN/i }));

    await waitFor(() => {
      expect(api.submitPin).toHaveBeenCalledWith("482910", "sess-persisted-77");
    });
  });
});
