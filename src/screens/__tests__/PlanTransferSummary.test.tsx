import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, test, vi } from "vitest";

import App from "../../App";
import type {
  CloseAppsResult,
  DiscoveredPeer,
  InitialStateResponse,
  LinmoveApi,
  MigrationPlan,
  PairingStatusEvent,
  RollbackSessionResponse,
  SystemLayerResult,
  TransferDoneEvent,
  TransferLogEvent,
  TransferProgress,
  UnlistenFn,
} from "../../api/tauri";

const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

function makeInitialState(
  overrides: Partial<InitialStateResponse> = {},
): InitialStateResponse {
  return {
    profile: {
      hostname: "old-thinkpad",
      username: "oldalex",
      home_dir: "/home/oldalex",
      distro_id: "arch",
      version_codename: null,
      distro_family: "arch_pacman",
      de: { kde_plasma: { major: 6 } },
      free_bytes: 120 * GIB,
      packages: ["git", "ripgrep", "neovim"],
      aur_packages: ["yay-bin", "visual-studio-code-bin"],
      flatpaks: [],
      appimages: [],
      snaps: [],
      printers: [],
      gpus: [],
      secure_boot: true,
      keyring_backend: "k_wallet",
      firewall: { status: "open" },
      hosts_entries: [],
      home_entries: [],
      has_libfuse2: false,
      has_snapd: false,
    },
    firewall: { status: "open" },
    elevation_mode: "pkexec_helper",
    is_appimage: false,
    transactions: [],
    pending_online: [],
    active_session_id: null,
    current_plan: null,
    state_dir: "/home/oldalex/.local/state/linmove",
    ...overrides,
  };
}

function makeRichPlan(overrides: Partial<MigrationPlan> = {}): MigrationPlan {
  const sessionId = overrides.session_id ?? "sess-plan-42";
  return {
    session_id: sessionId,
    sender_username: "oldalex",
    receiver_username: "newalex",
    items: [
      {
        rel_path: "Documents",
        size_bytes: 4 * GIB,
        is_dir: true,
        category: "files",
      },
      {
        rel_path: "Projects",
        size_bytes: 2 * GIB,
        is_dir: true,
        category: "files",
      },
      {
        rel_path: ".ssh",
        size_bytes: 32 * 1024,
        is_dir: true,
        category: "keys",
      },
      {
        rel_path: ".bashrc",
        size_bytes: 4 * 1024,
        is_dir: false,
        category: "configs",
      },
    ],
    de_transfer: {
      enabled_by_default: true,
      compatible: true,
      reason: "KDE Plasma 6 -> KDE Plasma 6",
      items: [".config/kdeglobals", ".config/kwinrc"],
      apply_on_next_login: true,
    },
    include_keyring: false,
    keyring_warning:
      "Cross-keyring migration (KWallet -> GnomeKeyring): Chromium and Electron browser secrets rely on differing os_crypt backends and will be migrated on a best-effort basis.",
    flatpaks: [
      {
        id: "org.mozilla.firefox",
        scope: "user",
        data_bytes: 350 * MIB,
      },
    ],
    heavy_flatpaks: [
      {
        id: "com.valvesoftware.Steam",
        scope: "user",
        data_bytes: 12 * GIB,
      },
    ],
    appimages: [
      {
        name: "Obsidian",
        path: "/home/oldalex/Applications/Obsidian.AppImage",
        desktop_entry: "/home/oldalex/.local/share/applications/obsidian.desktop",
        size_bytes: 140 * MIB,
      },
    ],
    snaps: [{ name: "kubectl", classic: true }],
    system_ops: {
      session_id: sessionId,
      distro_family: "fedora_dnf",
      target_username: "newalex",
      install_packages: ["git", "ripgrep"],
      install_snaps: [{ name: "kubectl", classic: true }],
      hosts_entries: [
        { ip: "10.0.0.15", hostname: "nas.local" },
        { ip: "192.168.1.90", hostname: "devbox.lan" },
      ],
      cups_printers: [
        {
          name: "OfficeLaser",
          uri: "ipp://192.168.1.20/ipp/print",
          paper: "A4",
          is_default: true,
        },
      ],
      add_groups: ["dialout", "gamemode"],
      enable_ntsync: true,
      set_vm_max_map_count: true,
      wifi_powersave_disable: true,
      dns_servers: ["1.1.1.1", "9.9.9.9"],
      install_gpu_driver: null,
    },
    hardware_recommendations: [
      {
        gpu: {
          vendor: "nvidia",
          model: "GeForce RTX 4070",
          active_driver: "nouveau",
        },
        driver_summary: "Install akmod-nvidia proprietary driver",
        install_hint: "sudo dnf install akmod-nvidia",
        action_token: "fedora-nvidia-akmod",
        secure_boot_warning: true,
        requires_admin: true,
      },
    ],
    running_app_warnings: [
      { app_id: "chrome", process_name: "chrome", pid: 4123 },
      { app_id: "telegram", process_name: "telegram-desktop", pid: 5567 },
    ],
    total_selected_bytes: 6 * GIB,
    backup_estimate_bytes: 1 * GIB,
    ...overrides,
  };
}

interface MockHarness {
  api: LinmoveApi;
  emitPeer: (peer: DiscoveredPeer) => void;
  emitPairingStatus: (event: PairingStatusEvent) => void;
  emitPlanReady: (plan: MigrationPlan) => void;
  emitTransferProgress: (progress: TransferProgress) => void;
  emitTransferLog: (entry: TransferLogEvent) => void;
  emitTransferDone: (done: TransferDoneEvent) => void;
}

function createMockApi(
  initialState: InitialStateResponse,
  overrides: Partial<LinmoveApi> = {},
): MockHarness {
  let peerListener: ((peer: DiscoveredPeer) => void) | null = null;
  let pairingListener: ((event: PairingStatusEvent) => void) | null = null;
  let planListener: ((plan: MigrationPlan) => void) | null = null;
  let progressListener: ((progress: TransferProgress) => void) | null = null;
  let logListener: ((entry: TransferLogEvent) => void) | null = null;
  let doneListener: ((done: TransferDoneEvent) => void) | null = null;
  const noopUnlisten: UnlistenFn = () => {};

  const api: LinmoveApi = {
    getInitialState: vi.fn(async () => initialState),
    startDiscovery: vi.fn(async () => {}),
    stopDiscovery: vi.fn(async () => {}),
    connectManualIp: vi.fn(async (addr: string): Promise<DiscoveredPeer> => ({
      instance_id: `manual-${addr}`,
      hostname: addr,
      role: "receiver",
      distro: "fedora",
      de: "kde_plasma_6",
      free_gb: 50,
      addr,
      source: "manual",
    })),
    startPairing: vi.fn(async (role, peerAddr): Promise<PairingStatusEvent> => {
      if (role === "receiver") {
        return {
          status: "awaiting_peer",
          role: "receiver",
          session_id: null,
          pin: "654321",
          remaining_attempts: 5,
          expires_in_secs: 300,
          peer_hostname: null,
          message: "Share PIN",
        };
      }
      return {
        status: "awaiting_pin",
        role: "sender",
        session_id: null,
        pin: null,
        remaining_attempts: null,
        expires_in_secs: null,
        peer_hostname: peerAddr ?? "fedora-new",
        message: "Enter PIN",
      };
    }),
    submitPin: vi.fn(async (): Promise<PairingStatusEvent> => ({
      status: "paired",
      role: "sender",
      session_id: "sess-plan-42",
      pin: null,
      remaining_attempts: null,
      expires_in_secs: null,
      peer_hostname: "fedora-new",
      message: "Paired",
    })),
    getMigrationPlan: vi.fn(async () => makeRichPlan()),
    closeRunningApps: vi.fn(async (): Promise<CloseAppsResult> => ({
      terminated_pids: [4123, 5567],
      remaining: [],
    })),
    submitPlanToReceiver: vi.fn(async () => {}),
    confirmAndStartTransfer: vi.fn(async () => {}),
    rejectTransfer: vi.fn(async () => {}),
    pauseTransfer: vi.fn(async () => {}),
    resumeTransfer: vi.fn(async () => {}),
    executeSystemLayer: vi.fn(async (): Promise<SystemLayerResult> => ({
      mode: "pkexec_helper",
      applied: true,
      script_path: null,
      message: "Applied system layer",
      warnings: [],
    })),
    rollbackSession: vi.fn(async (sessionId, dryRun): Promise<RollbackSessionResponse> => ({
      user_report: {
        session_id: sessionId,
        dry_run: dryRun,
        restored_files: ["/home/newalex/.bashrc", "/home/newalex/.ssh/config"],
        removed_files: ["/home/newalex/Documents/note.txt"],
        skipped_missing_files: [],
        dconf_restored: true,
        uninstalled_flatpaks: ["org.mozilla.firefox"],
        system_rollback_needed: true,
        warnings: ["Close browsers before reopening restored profiles."],
      },
      system_rolled_back: false,
      manual_command: `sudo /usr/libexec/linmove-helper --rollback ${sessionId}`,
      system_error: "Polkit agent unavailable",
      rollback_script_path: "/home/newalex/linmove-rollback.sh",
    })),
    resumeOnlineSession: vi.fn(async (sessionId) => ({
      session_id: sessionId,
      flatpaks_installed: [],
      system_layer: null,
      completed: true,
      logs: [],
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
    onTransferProgress: vi.fn(async (handler) => {
      progressListener = handler;
      return noopUnlisten;
    }),
    onTransferLog: vi.fn(async (handler) => {
      logListener = handler;
      return noopUnlisten;
    }),
    onTransferDone: vi.fn(async (handler) => {
      doneListener = handler;
      return noopUnlisten;
    }),
    ...overrides,
  };

  return {
    api,
    emitPeer: (peer) => peerListener?.(peer),
    emitPairingStatus: (event) => pairingListener?.(event),
    emitPlanReady: (plan) => planListener?.(plan),
    emitTransferProgress: (progress) => progressListener?.(progress),
    emitTransferLog: (entry) => logListener?.(entry),
    emitTransferDone: (done) => doneListener?.(done),
  };
}

async function navigateSenderToPlan(
  user: ReturnType<typeof userEvent.setup>,
  harness: MockHarness,
  freeGb = 100,
): Promise<void> {
  await user.click(await screen.findByRole("button", { name: /Отправить данные/i }));
  await waitFor(() => {
    expect(harness.api.onDiscoveryPeer).toHaveBeenCalled();
  });
  act(() => {
    harness.emitPeer({
      instance_id: "recv-1",
      hostname: "fedora-new",
      role: "receiver",
      distro: "fedora",
      de: "kde_plasma_6",
      free_gb: freeGb,
      addr: "192.168.1.42:41791",
      source: "mdns",
    });
  });
  await user.click(await screen.findByText("fedora-new"));
  const pinInput = await screen.findByLabelText(/PIN-код/i);
  await user.type(pinInput, "654321");
  await user.click(screen.getByRole("button", { name: /Подтвердить PIN/i }));
  await screen.findByTestId("plan-screen");
}

async function navigateReceiverToPlan(
  user: ReturnType<typeof userEvent.setup>,
  harness: MockHarness,
): Promise<void> {
  await user.click(await screen.findByRole("button", { name: /Принять данные/i }));
  await user.click(await screen.findByRole("button", { name: /Показать код сопряжения/i }));
  await waitFor(() => {
    expect(harness.api.onPairingStatus).toHaveBeenCalled();
  });
  act(() => {
    harness.emitPairingStatus({
      status: "paired",
      role: "receiver",
      session_id: "sess-plan-42",
      pin: null,
      remaining_attempts: null,
      expires_in_secs: null,
      peer_hostname: "old-thinkpad",
      message: "Paired",
    });
  });
  await screen.findByTestId("plan-screen");
}

describe("Screen 3: Smart Plan (Sender & Receiver)", () => {
  test("displays pre-flight running app banner and calls closeRunningApps", async () => {
    const user = userEvent.setup();
    const harness = createMockApi(makeInitialState());

    render(<App api={harness.api} />);
    await navigateSenderToPlan(user, harness);

    const banner = await screen.findByTestId("running-apps-banner");
    expect(within(banner).getByText(/chrome/i)).toBeInTheDocument();
    expect(within(banner).getByText(/telegram-desktop/i)).toBeInTheDocument();
    expect(within(banner).getByText(/4123/)).toBeInTheDocument();

    const closeBtn = within(banner).getByRole("button", {
      name: /Закрыть перед переносом/i,
    });
    await user.click(closeBtn);

    await waitFor(() => {
      expect(harness.api.closeRunningApps).toHaveBeenCalledWith(["chrome", "telegram"]);
    });

    await waitFor(() => {
      expect(screen.queryByTestId("running-apps-banner")).not.toBeInTheDocument();
    });
  });

  test("disables start button when selected + backup + reserve exceeds receiver free space", async () => {
    const user = userEvent.setup();
    // selected = 6 GiB, backup = 1 GiB, reserve = max(5% of 6 GiB, 2 GiB) = 2 GiB => need 9 GiB
    const harness = createMockApi(makeInitialState());

    render(<App api={harness.api} />);
    await navigateSenderToPlan(user, harness, 8);

    const startBtn = screen.getByRole("button", { name: /Начать переезд/i });
    expect(startBtn).toBeDisabled();
    expect(screen.getByTestId("space-warning")).toBeInTheDocument();
  });

  test("shows all 6 plan categories, Keyring PAM-unlock note + best-effort browser warning, and never renders a password input", async () => {
    const user = userEvent.setup();
    const plan = makeRichPlan({
      de_transfer: {
        enabled_by_default: false,
        compatible: false,
        reason: "KDE Plasma 6 -> GNOME (themes skipped)",
        items: [".local/share/fonts"],
        apply_on_next_login: false,
      },
    });
    const harness = createMockApi(makeInitialState(), {
      getMigrationPlan: vi.fn(async () => plan),
    });

    const { container } = render(<App api={harness.api} />);
    await navigateSenderToPlan(user, harness, 100);

    // Never render a receiver OS password input on Sender.
    expect(container.querySelector('input[type="password"]')).toBeNull();

    // Category sections present.
    expect(screen.getByText(/Личные файлы и папки/i)).toBeInTheDocument();
    expect(screen.getByText(/Ключи, конфиги и связка ключей/i)).toBeInTheDocument();
    expect(screen.getByText(/Приложения и профили/i)).toBeInTheDocument();
    expect(screen.getByText(/Интерфейс рабочего стола/i)).toBeInTheDocument();
    expect(screen.getByText(/Системные настройки и железо/i)).toBeInTheDocument();

    // Keyring opt-in toggle reveals PAM unlock note and best-effort warning.
    const keyringToggle = screen.getByRole("checkbox", {
      name: /Перенести связку ключей/i,
    });
    expect(keyringToggle).not.toBeChecked();
    await user.click(keyringToggle);
    expect(keyringToggle).toBeChecked();
    expect(screen.getByText(/PAM/i)).toBeInTheDocument();
    const keyringWarn = screen.getByTestId("keyring-warning");
    expect(within(keyringWarn).getByText(/Chromium and Electron/i)).toBeInTheDocument();
    expect(within(keyringWarn).getByText(/best-effort basis/i)).toBeInTheDocument();

    // Apps: normal Flatpak, heavy Flatpak > 5 GiB, AppImage + libfuse2, Snap, packages, AUR.
    expect(screen.getByText("org.mozilla.firefox")).toBeInTheDocument();
    expect(screen.getByText("com.valvesoftware.Steam")).toBeInTheDocument();
    expect(screen.getByText("> 5 ГБ")).toBeInTheDocument();
    expect(screen.getByText("Obsidian")).toBeInTheDocument();
    expect(screen.getByText(/libfuse2/i)).toBeInTheDocument();
    expect(screen.getByText("kubectl")).toBeInTheDocument();
    expect(screen.getByText("ripgrep")).toBeInTheDocument();
    expect(screen.getByText("yay-bin")).toBeInTheDocument();

    // DE mismatch explanation.
    expect(screen.getByText(/KDE Plasma 6 -> GNOME/i)).toBeInTheDocument();

    // System layer: /etc/hosts diff, CUPS printer, network tweaks, groups/kernel, Hardware Advisor + Secure Boot.
    const hostsDiff = screen.getByTestId("sender-hosts-diff");
    expect(within(hostsDiff).getByText("nas.local")).toBeInTheDocument();
    expect(within(hostsDiff).getByText("10.0.0.15")).toBeInTheDocument();
    expect(screen.getByText("OfficeLaser")).toBeInTheDocument();
    expect(screen.getByText(/wifi\.powersave = 2/i)).toBeInTheDocument();
    expect(screen.getByText(/dialout/i)).toBeInTheDocument();
    expect(screen.getByText(/ntsync/i)).toBeInTheDocument();
    expect(screen.getByText(/vm\.max_map_count/i)).toBeInTheDocument();
    expect(screen.getByText("GeForce RTX 4070")).toBeInTheDocument();
    expect(screen.getByText("Secure Boot")).toBeInTheDocument();

    // Opt-in GPU driver and submit plan.
    const gpuToggle = screen.getByRole("checkbox", {
      name: /akmod-nvidia/i,
    });
    await user.click(gpuToggle);

    await user.click(screen.getByRole("button", { name: /Начать переезд/i }));
    await waitFor(() => {
      expect(harness.api.submitPlanToReceiver).toHaveBeenCalledTimes(1);
    });
    const submitted = vi.mocked(harness.api.submitPlanToReceiver).mock.calls[0]?.[0];
    expect(submitted?.include_keyring).toBe(true);
    expect(submitted?.system_ops.install_gpu_driver).toBe("fedora-nvidia-akmod");
    expect(await screen.findByTestId("transfer-screen")).toBeInTheDocument();
  });

  test("Receiver waits for plan then shows confirmation gate with /etc/hosts diff and total size", async () => {
    const user = userEvent.setup();
    const harness = createMockApi(
      makeInitialState({
        profile: {
          ...makeInitialState().profile,
          hostname: "fedora-new",
          username: "newalex",
          home_dir: "/home/newalex",
          free_bytes: 120 * GIB,
          has_libfuse2: false,
        },
      }),
    );

    render(<App api={harness.api} />);
    await navigateReceiverToPlan(user, harness);

    expect(
      screen.getByText(/Ожидание формирования плана на старом ноутбуке/i),
    ).toBeInTheDocument();

    const plan = makeRichPlan();
    act(() => {
      harness.emitPlanReady(plan);
    });

    const hostsDiff = await screen.findByTestId("receiver-hosts-diff");
    expect(within(hostsDiff).getByText(/10\.0\.0\.15/)).toBeInTheDocument();
    expect(within(hostsDiff).getByText(/nas\.local/)).toBeInTheDocument();
    expect(screen.getAllByText(/6\.0 GB|6 GB|6\.0 ГБ/i).length).toBeGreaterThan(0);

    const acceptBtn = screen.getByRole("button", { name: /Принять и начать/i });
    await user.click(acceptBtn);

    await waitFor(() => {
      expect(harness.api.confirmAndStartTransfer).toHaveBeenCalledWith(plan);
    });
    expect(await screen.findByTestId("transfer-screen")).toBeInTheDocument();
  });
});

describe("Screen 4: Live Transfer & Generated Script Modal", () => {
  test("renders progress, speed/ETA, Pause/Resume controls, live logs, and AppImage script modal", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn(async () => {});
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    const scriptResult: SystemLayerResult = {
      mode: "generated_script",
      applied: false,
      script_path: "/home/newalex/linmove-system-apply.sh",
      message: "Generated apply script for AppImage mode.",
      warnings: ["Reboot after installing akmod-nvidia."],
    };

    const harness = createMockApi(
      makeInitialState({
        elevation_mode: "generated_script",
        is_appimage: true,
        profile: {
          ...makeInitialState().profile,
          hostname: "fedora-new",
          username: "newalex",
          home_dir: "/home/newalex",
          free_bytes: 120 * GIB,
        },
      }),
      {
        executeSystemLayer: vi.fn(async () => scriptResult),
      },
    );

    render(<App api={harness.api} />);
    await navigateReceiverToPlan(user, harness);

    const plan = makeRichPlan();
    act(() => {
      harness.emitPlanReady(plan);
    });
    await user.click(await screen.findByRole("button", { name: /Принять и начать/i }));
    await screen.findByTestId("transfer-screen");

    act(() => {
      harness.emitTransferProgress({
        bytes_done: 500 * MIB,
        total_bytes: 1000 * MIB,
        files_done: 25,
        total_files: 50,
        speed_bps: 10 * MIB,
        current_path: "Documents/report-2026.pdf",
      });
      harness.emitTransferLog({
        level: "info",
        message: "Verified BLAKE3 chunk #42",
        timestamp_secs: 1_730_000_100,
      });
    });

    expect(screen.getByText(/50%/)).toBeInTheDocument();
    expect(screen.getByText(/10\.0 MB\/s/i)).toBeInTheDocument();
    expect(screen.getByText("00:50")).toBeInTheDocument();
    expect(screen.getByText(/Documents\/report-2026\.pdf/)).toBeInTheDocument();

    // Pause -> Resume toggle.
    await user.click(screen.getByRole("button", { name: /Пауза/i }));
    await waitFor(() => {
      expect(harness.api.pauseTransfer).toHaveBeenCalledTimes(1);
    });
    await user.click(screen.getByRole("button", { name: /Продолжить/i }));
    await waitFor(() => {
      expect(harness.api.resumeTransfer).toHaveBeenCalledTimes(1);
    });

    // Expand live logs.
    await user.click(screen.getByRole("button", { name: /Журнал передачи/i }));
    expect(screen.getByText(/Verified BLAKE3 chunk #42/)).toBeInTheDocument();

    // Finish user transfer on Receiver with system ops -> stays on Screen 4 for system layer.
    act(() => {
      harness.emitTransferDone({
        session_id: "sess-plan-42",
        role: "receiver",
        success: true,
        summary: {
          session_id: "sess-plan-42",
          files_transferred: 50,
          files_skipped_resumed: 2,
          files_excluded: 5,
          bytes_total: 1000 * MIB,
          bytes_transferred: 1000 * MIB,
          chunks_sent_or_received: 120,
          discarded_stale_checkpoints: 0,
          backups: [],
          checkpoint_path: "/home/newalex/.local/state/linmove/checkpoint.json",
        },
        keyring_entries: 4,
        queued_online: false,
        rollback_script_path: "/home/newalex/linmove-rollback.sh",
        error: null,
      });
    });

    const applySystemBtn = await screen.findByRole("button", {
      name: /Сформировать скрипт|Применить системный слой/i,
    });
    await user.click(applySystemBtn);

    await waitFor(() => {
      expect(harness.api.executeSystemLayer).toHaveBeenCalledWith(plan.system_ops);
    });

    const modal = await screen.findByRole("dialog");
    expect(
      within(modal).getByText(/sudo bash \/home\/newalex\/linmove-system-apply\.sh/),
    ).toBeInTheDocument();
    expect(
      within(modal).getByText(/Reboot after installing akmod-nvidia\./),
    ).toBeInTheDocument();

    await user.click(within(modal).getByRole("button", { name: /Скопировать/i }));
    expect(writeText).toHaveBeenCalledWith(
      "sudo bash /home/newalex/linmove-system-apply.sh",
    );

    const closeButtons = within(modal).getAllByRole("button", { name: /Закрыть/i });
    await user.click(closeButtons[closeButtons.length - 1]!);

    await user.click(screen.getByRole("button", { name: /Перейти к итогам/i }));
    expect(await screen.findByTestId("summary-screen")).toBeInTheDocument();
  });
});

describe("Screen 5: Summary, Verification Checklist & Rollback", () => {
  test("renders verification checklist, offline_deferred badge, transaction ID, rollback trigger, and TTY hint", async () => {
    const user = userEvent.setup();
    const harness = createMockApi(
      makeInitialState({
        is_appimage: true,
        elevation_mode: "generated_script",
      }),
    );

    render(<App api={harness.api} />);
    await navigateSenderToPlan(user, harness, 100);
    await user.click(screen.getByRole("button", { name: /Начать переезд/i }));
    await screen.findByTestId("transfer-screen");

    act(() => {
      harness.emitTransferDone({
        session_id: "sess-plan-42",
        role: "sender",
        success: true,
        summary: {
          session_id: "sess-plan-42",
          files_transferred: 120,
          files_skipped_resumed: 7,
          files_excluded: 3,
          bytes_total: 6 * GIB,
          bytes_transferred: 5 * GIB,
          chunks_sent_or_received: 512,
          discarded_stale_checkpoints: 0,
          backups: [],
          checkpoint_path: "/home/oldalex/.local/state/linmove/checkpoint.json",
        },
        keyring_entries: 9,
        queued_online: true,
        rollback_script_path: "/home/newalex/linmove-rollback.sh",
        error: null,
      });
    });

    await screen.findByTestId("summary-screen");

    // Verification checklist + offline_deferred indicator.
    expect(screen.getByText("Целостность данных (BLAKE3)")).toBeInTheDocument();
    expect(screen.getByText(/Права доступа \.ssh и \.gnupg/i)).toBeInTheDocument();
    expect(screen.getByTestId("offline-deferred-banner")).toBeInTheDocument();
    expect(
      screen.getByText(/linmove resume-online --session sess-plan-42/),
    ).toBeInTheDocument();

    // Counters, transaction ID, and backup path.
    expect(screen.getByTestId("summary-session-id")).toHaveTextContent("sess-plan-42");
    expect(screen.getByText("120")).toBeInTheDocument();
    expect(screen.getByText("7")).toBeInTheDocument();
    expect(
      screen.getByText(/~\/\.linmove-backup\/sess-plan-42/),
    ).toBeInTheDocument();

    // Headless TTY hint & AppImage rollback script note.
    expect(
      screen.getByText(/linmove rollback --session sess-plan-42/),
    ).toBeInTheDocument();
    expect(screen.getByText(/\/home\/newalex\/linmove-rollback\.sh/)).toBeInTheDocument();

    // Rollback trigger & structured response display.
    await user.click(screen.getByRole("button", { name: /Откатить этот переезд/i }));
    await waitFor(() => {
      expect(harness.api.rollbackSession).toHaveBeenCalledWith("sess-plan-42", false);
    });

    const rollbackReport = await screen.findByTestId("summary-rollback-result");
    expect(within(rollbackReport).getByText(/Polkit agent unavailable/)).toBeInTheDocument();
    expect(
      within(rollbackReport).getByText(
        "sudo /usr/libexec/linmove-helper --rollback sess-plan-42",
      ),
    ).toBeInTheDocument();
    expect(within(rollbackReport).getByText(/linmove-rollback\.sh/)).toBeInTheDocument();
  });

  test("handles rollbackSession rejection without unhandled promise rejection", async () => {
    const user = userEvent.setup();
    const unhandled: unknown[] = [];
    const onUnhandled = (event: PromiseRejectionEvent): void => {
      unhandled.push(event.reason);
    };
    window.addEventListener("unhandledrejection", onUnhandled);

    try {
      const harness = createMockApi(makeInitialState(), {
        rollbackSession: vi.fn(async () => {
          throw new Error("Journal missing for sess-plan-42");
        }),
      });

      render(<App api={harness.api} />);
      await navigateSenderToPlan(user, harness, 100);
      await user.click(screen.getByRole("button", { name: /Начать переезд/i }));
      await screen.findByTestId("transfer-screen");

      act(() => {
        harness.emitTransferDone({
          session_id: "sess-plan-42",
          role: "sender",
          success: true,
          summary: {
            session_id: "sess-plan-42",
            files_transferred: 10,
            files_skipped_resumed: 0,
            files_excluded: 0,
            bytes_total: 100 * MIB,
            bytes_transferred: 100 * MIB,
            chunks_sent_or_received: 4,
            discarded_stale_checkpoints: 0,
            backups: [],
            checkpoint_path: "/home/oldalex/.local/state/linmove/checkpoint.json",
          },
          keyring_entries: 0,
          queued_online: false,
          rollback_script_path: null,
          error: null,
        });
      });

      await screen.findByTestId("summary-screen");
      const rollbackBtn = screen.getByRole("button", {
        name: /Откатить этот переезд/i,
      });
      await user.click(rollbackBtn);

      expect(
        await screen.findByText("Journal missing for sess-plan-42"),
      ).toBeInTheDocument();
      expect(rollbackBtn).toBeEnabled();

      // Let microtasks flush so any unhandled rejection would be reported.
      await act(async () => {
        await Promise.resolve();
      });
      expect(unhandled).toHaveLength(0);
    } finally {
      window.removeEventListener("unhandledrejection", onUnhandled);
    }
  });
});

describe("Round 1 Review Regressions", () => {
  test("unchecking normal Flatpak and uncovered AppImage recalculates space without double-subtracting covered AppImage", async () => {
    const user = userEvent.setup();
    // items (Applications: 2 GiB) + flatpak (2 GiB) + uncovered AppImage (2 GiB) = 6 GiB
    // covered AppImage (Applications/Covered.AppImage: 1 GiB) is already inside Applications so NOT added separately.
    // backup = 1 GiB, reserve = max(5%, 2 GiB) = 2 GiB => required = 9 GiB > free 7 GiB.
    const plan = makeRichPlan({
      items: [
        {
          rel_path: "Applications",
          size_bytes: 2 * GIB,
          is_dir: true,
          category: "files",
        },
      ],
      flatpaks: [
        {
          id: "org.gimp.GIMP",
          scope: "user",
          data_bytes: 2 * GIB,
        },
      ],
      heavy_flatpaks: [],
      appimages: [
        {
          name: "CoveredTool",
          path: "Applications/Covered.AppImage",
          desktop_entry: null,
          size_bytes: 1 * GIB,
        },
        {
          name: "StandaloneTool",
          path: "opt/Standalone.AppImage",
          desktop_entry: null,
          size_bytes: 2 * GIB,
        },
      ],
      total_selected_bytes: 6 * GIB,
      backup_estimate_bytes: 1 * GIB,
    });
    const harness = createMockApi(makeInitialState(), {
      getMigrationPlan: vi.fn(async () => plan),
    });

    render(<App api={harness.api} />);
    await navigateSenderToPlan(user, harness, 7);

    const startBtn = screen.getByRole("button", { name: /Начать переезд/i });
    expect(startBtn).toBeDisabled();

    // Unchecking the covered AppImage must NOT reduce total_selected_bytes (no double subtraction).
    await user.click(screen.getByRole("checkbox", { name: /CoveredTool/i }));
    expect(startBtn).toBeDisabled();

    // Unchecking the 2 GiB Flatpak drops selected to 4 GiB => required = 4 + 1 + 2 = 7 GiB (fits 7 GiB).
    await user.click(screen.getByRole("checkbox", { name: /org\.gimp\.GIMP/i }));
    expect(startBtn).toBeEnabled();

    // Unchecking the 2 GiB uncovered AppImage drops selected further to 2 GiB.
    await user.click(screen.getByRole("checkbox", { name: /StandaloneTool/i }));
    await user.click(startBtn);

    await waitFor(() => {
      expect(harness.api.submitPlanToReceiver).toHaveBeenCalledTimes(1);
    });
    const submitted = vi.mocked(harness.api.submitPlanToReceiver).mock.calls[0]?.[0];
    expect(submitted?.total_selected_bytes).toBe(2 * GIB);
  });

  test("always renders opt-in checkboxes for wifi_powersave_disable, enable_ntsync, and set_vm_max_map_count even when initialized false", async () => {
    const user = userEvent.setup();
    const base = makeRichPlan();
    const plan = makeRichPlan({
      system_ops: {
        ...base.system_ops,
        wifi_powersave_disable: false,
        enable_ntsync: false,
        set_vm_max_map_count: false,
      },
    });
    const harness = createMockApi(makeInitialState(), {
      getMigrationPlan: vi.fn(async () => plan),
    });

    render(<App api={harness.api} />);
    await navigateSenderToPlan(user, harness, 100);

    const wifiCheckbox = screen.getByRole("checkbox", {
      name: /wifi\.powersave = 2/i,
    });
    const ntsyncCheckbox = screen.getByRole("checkbox", {
      name: /ntsync/i,
    });
    const vmMaxMapCheckbox = screen.getByRole("checkbox", {
      name: /vm\.max_map_count = 1048576/i,
    });

    expect(wifiCheckbox).not.toBeChecked();
    expect(ntsyncCheckbox).not.toBeChecked();
    expect(vmMaxMapCheckbox).not.toBeChecked();

    await user.click(wifiCheckbox);
    await user.click(ntsyncCheckbox);
    await user.click(vmMaxMapCheckbox);

    await user.click(screen.getByRole("button", { name: /Начать переезд/i }));
    await waitFor(() => {
      expect(harness.api.submitPlanToReceiver).toHaveBeenCalledTimes(1);
    });
    const submitted = vi.mocked(harness.api.submitPlanToReceiver).mock.calls[0]?.[0];
    expect(submitted?.system_ops.wifi_powersave_disable).toBe(true);
    expect(submitted?.system_ops.enable_ntsync).toBe(true);
    expect(submitted?.system_ops.set_vm_max_map_count).toBe(true);
  });
});

describe("Final Fix Wave UI Regressions", () => {
  test("disables GPU advisor toggle when action_token is null", async () => {
    const user = userEvent.setup();
    const plan = makeRichPlan({
      hardware_recommendations: [
        {
          gpu: {
            vendor: "nvidia",
            model: "GeForce RTX 4070",
            active_driver: "nouveau",
          },
          driver_summary: "Install proprietary NVIDIA driver",
          install_hint: "Install the proprietary NVIDIA driver package for your distribution.",
          action_token: null,
          secure_boot_warning: false,
          requires_admin: true,
        },
      ],
    });
    const harness = createMockApi(makeInitialState(), {
      getMigrationPlan: vi.fn(async () => plan),
    });

    render(<App api={harness.api} />);
    await navigateSenderToPlan(user, harness, 100);

    const gpuToggle = screen.getByRole("checkbox", {
      name: /Install the proprietary NVIDIA driver package/i,
    });
    expect(gpuToggle).toBeDisabled();
    expect(gpuToggle).not.toBeChecked();
  });

  test("unchecking includeDe removes DE-only items from customizedPlan.items and sets enabled_by_default=false", async () => {
    const user = userEvent.setup();
    const base = makeRichPlan();
    const plan = makeRichPlan({
      items: [
        ...base.items,
        {
          rel_path: ".config/kdeglobals",
          size_bytes: 512,
          is_dir: false,
          category: "configs",
        },
        {
          rel_path: ".config/kwinrc",
          size_bytes: 512,
          is_dir: false,
          category: "configs",
        },
        {
          rel_path: ".local/share/fonts",
          size_bytes: 2048,
          is_dir: true,
          category: "configs",
        },
      ],
      de_transfer: {
        enabled_by_default: true,
        compatible: true,
        reason: "KDE Plasma 6 -> KDE Plasma 6",
        items: [".config/kdeglobals", ".config/kwinrc", ".local/share/fonts"],
        apply_on_next_login: true,
      },
    });
    const harness = createMockApi(makeInitialState(), {
      getMigrationPlan: vi.fn(async () => plan),
    });

    render(<App api={harness.api} />);
    await navigateSenderToPlan(user, harness, 100);

    const deToggle = screen.getByRole("checkbox", {
      name: /Перенести настройки окружения рабочего стола/i,
    });
    expect(deToggle).toBeChecked();
    await user.click(deToggle);
    expect(deToggle).not.toBeChecked();

    await user.click(screen.getByRole("button", { name: /Начать переезд/i }));
    await waitFor(() => {
      expect(harness.api.submitPlanToReceiver).toHaveBeenCalledTimes(1);
    });
    const submitted = vi.mocked(harness.api.submitPlanToReceiver).mock.calls[0]?.[0];
    expect(submitted?.de_transfer.enabled_by_default).toBe(false);
    expect(submitted?.de_transfer.items).toEqual([]);
    const rels = submitted?.items.map((i) => i.rel_path) ?? [];
    expect(rels).not.toContain(".config/kdeglobals");
    expect(rels).not.toContain(".config/kwinrc");
    expect(rels).toContain(".local/share/fonts");
    expect(rels).toContain("Documents");
  });

  test("ReceiverPlanView renders Reject button, calls rejectTransfer, and resets wizard", async () => {
    const user = userEvent.setup();
    const rejectTransfer = vi.fn(async () => {});
    const harness = createMockApi(
      makeInitialState({
        profile: {
          ...makeInitialState().profile,
          hostname: "fedora-new",
          username: "newalex",
          home_dir: "/home/newalex",
          free_bytes: 120 * GIB,
        },
      }),
      { rejectTransfer },
    );

    render(<App api={harness.api} />);
    await navigateReceiverToPlan(user, harness);

    act(() => {
      harness.emitPlanReady(makeRichPlan());
    });

    const rejectBtn = await screen.findByRole("button", { name: /Отклонить/i });
    await user.click(rejectBtn);

    await waitFor(() => {
      expect(rejectTransfer).toHaveBeenCalledTimes(1);
    });
    expect(
      await screen.findByText("Выберите роль этого ноутбука"),
    ).toBeInTheDocument();
  });

  test("renders PeerComparisonPanel, per-item receiver status badges, and Select All / Clear All across all categories", async () => {
    const user = userEvent.setup();
    const basePlan = makeRichPlan();
    const comparison = {
      sender: {
        hostname: "old-thinkpad",
        username: "alex",
        distro_id: "ubuntu",
        version_codename: "noble",
        distro_family: "debian_apt" as const,
        de: { kde_plasma: { major: 6 } },
        free_bytes: 80 * GIB,
        keyring_backend: "k_wallet" as const,
        has_flatpak: true,
        has_snapd: true,
        has_libfuse2: true,
        gpus: [],
        secure_boot: false,
      },
      receiver: {
        hostname: "new-fedora",
        username: "newalex",
        distro_id: "fedora",
        version_codename: null,
        distro_family: "fedora_dnf" as const,
        de: "gnome" as const,
        free_bytes: 200 * GIB,
        keyring_backend: "gnome_keyring" as const,
        has_flatpak: false,
        has_snapd: false,
        has_libfuse2: false,
        gpus: [
          {
            vendor: "nvidia" as const,
            model: "RTX 4060",
            active_driver: "nouveau",
          },
        ],
        secure_boot: true,
      },
      item_statuses: [
        { rel_path: "Projects", exists_on_receiver: false, receiver_size_bytes: 0 },
        { rel_path: "Documents", exists_on_receiver: true, receiver_size_bytes: 2 * GIB },
        { rel_path: ".ssh", exists_on_receiver: false, receiver_size_bytes: 0 },
      ],
      already_installed_flatpaks: ["org.mozilla.firefox"],
      missing_flatpaks: ["org.gimp.GIMP"],
      already_installed_appimages: [],
      missing_appimages: ["Applications/Obsidian.AppImage"],
      already_installed_snaps: [],
      missing_snaps: [],
      skipped_snaps_no_snapd: 2,
      already_installed_packages: ["git"],
      mapped_packages: [{ source: "build-essential", target: "ripgrep" }],
      unmapped_packages: ["custom-ppa-tool"],
      missing_groups: ["dialout"],
      already_in_groups: ["gamemode"],
      already_present_hosts: [{ ip: "10.0.0.1", hostname: "router.local" }],
      already_present_printers: ["ExistingPrinter"],
    };

    const planWithCmp: MigrationPlan = {
      ...basePlan,
      snaps: [],
      system_ops: {
        ...basePlan.system_ops,
        add_groups: ["dialout"],
      },
      comparison,
    };

    const harness = createMockApi(makeInitialState(), {
      getMigrationPlan: vi.fn(async () => planWithCmp),
    });

    render(<App api={harness.api} />);
    await navigateSenderToPlan(user, harness);

    const cmpPanel = await screen.findByTestId("peer-comparison-panel");
    expect(cmpPanel).toHaveTextContent("old-thinkpad");
    expect(cmpPanel).toHaveTextContent("new-fedora");
    expect(cmpPanel).toHaveTextContent("Кросс-дистрибутивный перевод пакетов");
    expect(cmpPanel).toHaveTextContent("Flatpak: Нет");
    expect(cmpPanel).toHaveTextContent("libfuse2: Нет");

    expect(screen.getByText(/Уже установлен \(только данные\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Установим \+ данные/i)).toBeInTheDocument();
    expect(screen.getByText(/из build-essential/i)).toBeInTheDocument();
    expect(screen.getByText(/Уже установлено на новом \(1\)/i)).toBeInTheDocument();
    expect(screen.getByText("custom-ppa-tool")).toBeInTheDocument();
    expect(screen.getByText(/Уже в группах на новом: gamemode/i)).toBeInTheDocument();
    expect(screen.getByText(/пропущено snap-приложений: 2/i)).toBeInTheDocument();

    // Verify Select All / Clear All controls exist across all checkbox sections (>= 7 sections here)
    const clearButtons = screen.getAllByRole("button", { name: "Снять все" });
    const selectButtons = screen.getAllByRole("button", { name: "Выбрать все" });
    expect(clearButtons.length).toBeGreaterThanOrEqual(7);
    expect(selectButtons.length).toBeGreaterThanOrEqual(7);

    // Toggle Clear All + Select All on System Packages (ripgrep, btop)
    const ripgrepCheckbox = screen.getByRole("checkbox", { name: /ripgrep/i });
    expect(ripgrepCheckbox).toBeChecked();
    for (const btn of clearButtons) {
      if (!btn.hasAttribute("disabled")) {
        await user.click(btn);
      }
    }
    expect(ripgrepCheckbox).not.toBeChecked();
    for (const btn of selectButtons) {
      if (!btn.hasAttribute("disabled")) {
        await user.click(btn);
      }
    }
    expect(ripgrepCheckbox).toBeChecked();
  });

  test("Receiver waiting screen displays PeerComparisonPanel immediately after pairing", async () => {
    const user = userEvent.setup();
    const harness = createMockApi(makeInitialState());

    render(<App api={harness.api} />);
    await user.click(
      await screen.findByRole("button", { name: /Принять данные/i }),
    );
    await user.click(
      await screen.findByRole("button", { name: /Показать код сопряжения/i }),
    );

    act(() => {
      harness.emitPairingStatus({
        status: "paired",
        role: "receiver",
        session_id: "sess-wait-cmp",
        pin: null,
        remaining_attempts: null,
        expires_in_secs: null,
        peer_hostname: "old-thinkpad",
        message: "Paired with Sender.",
        comparison: {
          sender: {
            hostname: "old-thinkpad",
            username: "alex",
            distro_id: "ubuntu",
            version_codename: "noble",
            distro_family: "debian_apt",
            de: { kde_plasma: { major: 6 } },
            free_bytes: 50 * GIB,
            keyring_backend: "k_wallet",
            has_flatpak: true,
            has_snapd: false,
            has_libfuse2: true,
            gpus: [],
            secure_boot: false,
          },
          receiver: {
            hostname: "new-laptop",
            username: "newalex",
            distro_id: "fedora",
            version_codename: null,
            distro_family: "fedora_dnf",
            de: { kde_plasma: { major: 6 } },
            free_bytes: 200 * GIB,
            keyring_backend: "k_wallet",
            has_flatpak: true,
            has_snapd: false,
            has_libfuse2: true,
            gpus: [],
            secure_boot: false,
          },
          item_statuses: [],
          already_installed_flatpaks: [],
          missing_flatpaks: [],
          already_installed_appimages: [],
          missing_appimages: [],
          already_installed_snaps: [],
          missing_snaps: [],
          skipped_snaps_no_snapd: 0,
          already_installed_packages: [],
          mapped_packages: [],
          unmapped_packages: [],
          missing_groups: [],
          already_in_groups: [],
          already_present_hosts: [],
          already_present_printers: [],
        },
      });
    });

    expect(
      await screen.findByText(/Ожидание формирования плана на старом ноутбуке/i),
    ).toBeInTheDocument();
    const cmpPanel = screen.getByTestId("peer-comparison-panel");
    expect(cmpPanel).toHaveTextContent("old-thinkpad");
    expect(cmpPanel).toHaveTextContent("new-laptop");
  });
});
