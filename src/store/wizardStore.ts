import {
  createContext,
  createElement,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";

import {
  extractErrorMessage,
  hasSystemOpsPayload,
  linmoveApi,
  type CloseAppsResult,
  type DiscoveredPeer,
  type InitialStateResponse,
  type LinmoveApi,
  type MigrationPlan,
  type PairingStatusEvent,
  type ResumeOnlineResult,
  type Role,
  type RollbackSessionResponse,
  type SystemLayerResult,
  type SystemOpsPlan,
  type TransferDoneEvent,
  type TransferLogEvent,
  type TransferProgress,
  type UnlistenFn,
} from "../api/tauri";

export type WizardStep = 1 | 2 | 3 | 4 | 5;

export interface WizardState {
  step: WizardStep;
  role: Role | null;
  initialState: InitialStateResponse | null;
  loadingInitial: boolean;
  peers: DiscoveredPeer[];
  selectedPeer: DiscoveredPeer | null;
  discoveryActive: boolean;
  pairingStatus: PairingStatusEvent | null;
  pairingPending: boolean;
  migrationPlan: MigrationPlan | null;
  transferProgress: TransferProgress | null;
  transferLogs: TransferLogEvent[];
  transferDone: TransferDoneEvent | null;
  systemLayerResult: SystemLayerResult | null;
  rollbackResult: RollbackSessionResponse | null;
  resumeOnlineResult: ResumeOnlineResult | null;
  errorBanner: string | null;
  interruptedSessionId: string | null;
}

export interface WizardActions {
  setStep: (step: WizardStep) => void;
  selectRole: (role: Role) => Promise<void>;
  refreshInitialState: () => Promise<void>;
  startDiscovery: (role: Role) => Promise<void>;
  stopDiscovery: () => Promise<void>;
  connectManualIp: (addr: string) => Promise<DiscoveredPeer>;
  selectPeerAndPair: (peer: DiscoveredPeer) => Promise<void>;
  startPairing: (role: Role, peerAddr?: string | null) => Promise<PairingStatusEvent>;
  submitPin: (pin: string) => Promise<void>;
  resumeInterruptedSession: () => Promise<void>;
  refreshMigrationPlan: () => Promise<MigrationPlan>;
  closeRunningApps: (appIds: string[]) => Promise<CloseAppsResult>;
  submitPlanToReceiver: (plan: MigrationPlan) => Promise<void>;
  confirmAndStartTransfer: (plan?: MigrationPlan | null) => Promise<void>;
  rejectTransfer: (reason?: string | null) => Promise<void>;
  pauseTransfer: () => Promise<void>;
  resumeTransfer: () => Promise<void>;
  executeSystemLayer: (plan: SystemOpsPlan) => Promise<SystemLayerResult>;
  rollbackSession: (sessionId: string, dryRun: boolean) => Promise<RollbackSessionResponse>;
  resumeOnlineSession: (sessionId: string) => Promise<ResumeOnlineResult>;
  setMigrationPlan: (plan: MigrationPlan | null) => void;
  clearRollbackResult: () => void;
  clearResumeOnlineResult: () => void;
  setError: (message: string | null) => void;
  resetWizard: () => void;
}

export interface WizardContextValue extends WizardState, WizardActions {}

const WizardContext = createContext<WizardContextValue | null>(null);

export interface WizardProviderProps {
  api?: LinmoveApi;
  children: ReactNode;
}

function upsertPeer(
  existing: readonly DiscoveredPeer[],
  incoming: DiscoveredPeer,
): DiscoveredPeer[] {
  const index = existing.findIndex(
    (peer) => peer.instance_id === incoming.instance_id || peer.addr === incoming.addr,
  );
  if (index === -1) {
    return [...existing, incoming];
  }
  const next = [...existing];
  next[index] = incoming;
  return next;
}

export function WizardProvider({ api = linmoveApi, children }: WizardProviderProps) {
  const [step, setStep] = useState<WizardStep>(1);
  const [role, setRole] = useState<Role | null>(null);
  const [initialState, setInitialState] = useState<InitialStateResponse | null>(null);
  const [loadingInitial, setLoadingInitial] = useState<boolean>(true);
  const [peers, setPeers] = useState<DiscoveredPeer[]>([]);
  const [selectedPeer, setSelectedPeer] = useState<DiscoveredPeer | null>(null);
  const [discoveryActive, setDiscoveryActive] = useState<boolean>(false);
  const [pairingStatus, setPairingStatus] = useState<PairingStatusEvent | null>(null);
  const [pairingPending, setPairingPending] = useState<boolean>(false);
  const [migrationPlan, setMigrationPlan] = useState<MigrationPlan | null>(null);
  const [transferProgress, setTransferProgress] = useState<TransferProgress | null>(null);
  const [transferLogs, setTransferLogs] = useState<TransferLogEvent[]>([]);
  const [transferDone, setTransferDone] = useState<TransferDoneEvent | null>(null);
  const [systemLayerResult, setSystemLayerResult] = useState<SystemLayerResult | null>(null);
  const [rollbackResult, setRollbackResult] = useState<RollbackSessionResponse | null>(null);
  const [resumeOnlineResult, setResumeOnlineResult] = useState<ResumeOnlineResult | null>(null);
  const [resumeSessionId, setResumeSessionId] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const migrationPlanRef = useRef<MigrationPlan | null>(null);

  useEffect(() => {
    migrationPlanRef.current = migrationPlan;
  }, [migrationPlan]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const refreshInitialState = useCallback(async (): Promise<void> => {
    setLoadingInitial(true);
    try {
      const data = await api.getInitialState();
      if (!mountedRef.current) {
        return;
      }
      setInitialState(data);
      if (data.current_plan !== null) {
        setMigrationPlan((prev) => prev ?? data.current_plan);
      }
    } catch (err: unknown) {
      if (mountedRef.current) {
        setErrorBanner(extractErrorMessage(err));
      }
    } finally {
      if (mountedRef.current) {
        setLoadingInitial(false);
      }
    }
  }, [api]);

  useEffect(() => {
    void refreshInitialState();
  }, [refreshInitialState]);

  // Subscribe to all 6 backend Tauri events with StrictMode-safe cleanup.
  useEffect(() => {
    let active = true;
    const unlisteners: UnlistenFn[] = [];

    const register = (promise: Promise<UnlistenFn>): void => {
      void promise
        .then((unlisten) => {
          if (!active) {
            unlisten();
            return;
          }
          unlisteners.push(unlisten);
        })
        .catch(() => {
          // Event registration errors surface only if backend listener fails unexpectedly.
        });
    };

    register(
      api.onDiscoveryPeer((peer) => {
        if (!active) {
          return;
        }
        setPeers((prev) => upsertPeer(prev, peer));
      }),
    );

    register(
      api.onPairingStatus((event) => {
        if (!active) {
          return;
        }
        setPairingStatus(event);
        if (event.status === "paired") {
          setErrorBanner(null);
          setStep(3);
        }
      }),
    );

    register(
      api.onPlanReady((plan) => {
        if (!active) {
          return;
        }
        setMigrationPlan(plan);
      }),
    );

    register(
      api.onTransferProgress((progress) => {
        if (!active) {
          return;
        }
        setTransferProgress(progress);
      }),
    );

    register(
      api.onTransferLog((entry) => {
        if (!active) {
          return;
        }
        setTransferLogs((prev) => [...prev, entry]);
      }),
    );

    register(
      api.onTransferDone((done) => {
        if (!active) {
          return;
        }
        setTransferDone(done);
        if (!done.success && done.error !== null) {
          setErrorBanner(done.error);
        }
        const activePlan = migrationPlanRef.current;
        const receiverNeedsSystemStep =
          done.role === "receiver" &&
          done.success &&
          !done.queued_online &&
          activePlan !== null &&
          hasSystemOpsPayload(activePlan.system_ops);
        if (!receiverNeedsSystemStep) {
          setStep(5);
        }
      }),
    );

    return () => {
      active = false;
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  }, [api]);

  const startDiscovery = useCallback(
    async (targetRole: Role): Promise<void> => {
      try {
        await api.startDiscovery(targetRole);
        if (mountedRef.current) {
          setDiscoveryActive(true);
        }
      } catch (err: unknown) {
        if (mountedRef.current) {
          setDiscoveryActive(false);
          setErrorBanner(extractErrorMessage(err));
        }
      }
    },
    [api],
  );

  const stopDiscovery = useCallback(async (): Promise<void> => {
    try {
      await api.stopDiscovery();
    } catch (err: unknown) {
      if (mountedRef.current) {
        setErrorBanner(extractErrorMessage(err));
      }
    } finally {
      if (mountedRef.current) {
        setDiscoveryActive(false);
      }
    }
  }, [api]);

  const selectRole = useCallback(
    async (nextRole: Role): Promise<void> => {
      setRole(nextRole);
      setErrorBanner(null);
      setPairingStatus(null);
      if (nextRole === "sender") {
        setPeers([]);
        setSelectedPeer(null);
      }
      await startDiscovery(nextRole);
    },
    [startDiscovery],
  );

  const connectManualIp = useCallback(
    async (addr: string): Promise<DiscoveredPeer> => {
      setErrorBanner(null);
      const peer = await api.connectManualIp(addr.trim());
      if (mountedRef.current) {
        setPeers((prev) => upsertPeer(prev, peer));
        setSelectedPeer(peer);
      }
      return peer;
    },
    [api],
  );

  const startPairing = useCallback(
    async (targetRole: Role, peerAddr: string | null = null): Promise<PairingStatusEvent> => {
      setPairingPending(true);
      setErrorBanner(null);
      try {
        const event =
          resumeSessionId !== null
            ? await api.startPairing(targetRole, peerAddr, resumeSessionId)
            : await api.startPairing(targetRole, peerAddr);
        if (mountedRef.current) {
          setRole(targetRole);
          setPairingStatus(event);
          setStep(event.status === "paired" ? 3 : 2);
        }
        return event;
      } catch (err: unknown) {
        const msg = extractErrorMessage(err);
        if (mountedRef.current) {
          setErrorBanner(msg);
        }
        throw err;
      } finally {
        if (mountedRef.current) {
          setPairingPending(false);
        }
      }
    },
    [api, resumeSessionId],
  );

  const selectPeerAndPair = useCallback(
    async (peer: DiscoveredPeer): Promise<void> => {
      setSelectedPeer(peer);
      setErrorBanner(null);
      try {
        await startPairing("sender", peer.addr);
      } catch {
        // Error banner already updated in startPairing.
      }
    },
    [startPairing],
  );

  const submitPin = useCallback(
    async (pin: string): Promise<void> => {
      setPairingPending(true);
      setErrorBanner(null);
      try {
        const event =
          resumeSessionId !== null
            ? await api.submitPin(pin, resumeSessionId)
            : await api.submitPin(pin);
        if (mountedRef.current) {
          setPairingStatus(event);
          if (event.status === "paired") {
            setStep(3);
          }
        }
      } catch (err: unknown) {
        const message = extractErrorMessage(err);
        if (mountedRef.current) {
          setPairingStatus((prev) => {
            const isTerminalOrRetryEvent =
              prev?.status === "pin_rotated" ||
              prev?.status === "rate_limited" ||
              prev?.status === "failed";
            return {
              status: isTerminalOrRetryEvent ? prev.status : "retry_required",
              role: "sender",
              session_id: null,
              pin: null,
              remaining_attempts: prev?.remaining_attempts ?? null,
              expires_in_secs: null,
              peer_hostname: prev?.peer_hostname ?? selectedPeer?.hostname ?? null,
              message: isTerminalOrRetryEvent ? (prev.message ?? message) : message,
            };
          });
        }
      } finally {
        if (mountedRef.current) {
          setPairingPending(false);
        }
      }
    },
    [api, resumeSessionId, selectedPeer],
  );

  const resumeInterruptedSession = useCallback(async (): Promise<void> => {
    setErrorBanner(null);
    const activeId = initialState?.active_session_id ?? null;
    if (initialState?.current_plan !== null && initialState?.current_plan !== undefined) {
      try {
        const plan = await api.getMigrationPlan();
        if (mountedRef.current) {
          setMigrationPlan(plan);
          setStep(3);
        }
      } catch (err: unknown) {
        if (mountedRef.current) {
          setErrorBanner(extractErrorMessage(err));
          setStep(2);
        }
      }
      return;
    }
    if (activeId !== null) {
      setResumeSessionId(activeId);
    }
  }, [api, initialState]);

  const refreshMigrationPlan = useCallback(async (): Promise<MigrationPlan> => {
    const plan = await api.getMigrationPlan();
    if (mountedRef.current) {
      setMigrationPlan(plan);
    }
    return plan;
  }, [api]);

  const closeRunningApps = useCallback(
    (appIds: string[]): Promise<CloseAppsResult> => api.closeRunningApps(appIds),
    [api],
  );

  const submitPlanToReceiver = useCallback(
    async (plan: MigrationPlan): Promise<void> => {
      await api.submitPlanToReceiver(plan);
      if (mountedRef.current) {
        setMigrationPlan(plan);
        setTransferLogs([]);
        setTransferProgress(null);
        setTransferDone(null);
        setStep(4);
      }
    },
    [api],
  );

  const confirmAndStartTransfer = useCallback(
    async (plan: MigrationPlan | null = null): Promise<void> => {
      await api.confirmAndStartTransfer(plan);
      if (mountedRef.current) {
        if (plan !== null) {
          setMigrationPlan(plan);
        }
        setTransferLogs([]);
        setTransferProgress(null);
        setTransferDone(null);
        setStep(4);
      }
    },
    [api],
  );

  const pauseTransfer = useCallback(async (): Promise<void> => {
    await api.pauseTransfer();
  }, [api]);

  const resumeTransfer = useCallback(async (): Promise<void> => {
    await api.resumeTransfer();
  }, [api]);

  const executeSystemLayer = useCallback(
    async (plan: SystemOpsPlan): Promise<SystemLayerResult> => {
      const result = await api.executeSystemLayer(plan);
      if (mountedRef.current) {
        setSystemLayerResult(result);
      }
      return result;
    },
    [api],
  );

  const rollbackSession = useCallback(
    async (sessionId: string, dryRun: boolean): Promise<RollbackSessionResponse> => {
      setErrorBanner(null);
      try {
        const result = await api.rollbackSession(sessionId, dryRun);
        if (mountedRef.current) {
          setRollbackResult(result);
        }
        return result;
      } catch (err: unknown) {
        if (mountedRef.current) {
          setErrorBanner(extractErrorMessage(err));
        }
        throw err;
      }
    },
    [api],
  );

  const resumeOnlineSession = useCallback(
    async (sessionId: string): Promise<ResumeOnlineResult> => {
      setErrorBanner(null);
      try {
        const result = await api.resumeOnlineSession(sessionId);
        if (mountedRef.current) {
          setResumeOnlineResult(result);
        }
        return result;
      } catch (err: unknown) {
        if (mountedRef.current) {
          setErrorBanner(extractErrorMessage(err));
        }
        throw err;
      }
    },
    [api],
  );

  const clearRollbackResult = useCallback(() => setRollbackResult(null), []);
  const clearResumeOnlineResult = useCallback(() => setResumeOnlineResult(null), []);
  const setError = useCallback((message: string | null) => setErrorBanner(message), []);

  const resetWizard = useCallback(() => {
    setStep(1);
    setRole(null);
    setPeers([]);
    setSelectedPeer(null);
    setDiscoveryActive(false);
    setPairingStatus(null);
    setMigrationPlan(null);
    setTransferProgress(null);
    setTransferLogs([]);
    setTransferDone(null);
    setSystemLayerResult(null);
    setResumeSessionId(null);
    setErrorBanner(null);
  }, []);

  const rejectTransfer = useCallback(
    async (reason: string | null = null): Promise<void> => {
      await api.rejectTransfer(reason);
      if (mountedRef.current) {
        resetWizard();
      }
    },
    [api, resetWizard],
  );

  const interruptedSessionId = initialState?.active_session_id ?? null;

  const value = useMemo<WizardContextValue>(
    () => ({
      step,
      role,
      initialState,
      loadingInitial,
      peers,
      selectedPeer,
      discoveryActive,
      pairingStatus,
      pairingPending,
      migrationPlan,
      transferProgress,
      transferLogs,
      transferDone,
      systemLayerResult,
      rollbackResult,
      resumeOnlineResult,
      errorBanner,
      interruptedSessionId,
      setStep,
      selectRole,
      refreshInitialState,
      startDiscovery,
      stopDiscovery,
      connectManualIp,
      selectPeerAndPair,
      startPairing,
      submitPin,
      resumeInterruptedSession,
      refreshMigrationPlan,
      closeRunningApps,
      submitPlanToReceiver,
      confirmAndStartTransfer,
      rejectTransfer,
      pauseTransfer,
      resumeTransfer,
      executeSystemLayer,
      rollbackSession,
      resumeOnlineSession,
      setMigrationPlan,
      clearRollbackResult,
      clearResumeOnlineResult,
      setError,
      resetWizard,
    }),
    [
      step,
      role,
      initialState,
      loadingInitial,
      peers,
      selectedPeer,
      discoveryActive,
      pairingStatus,
      pairingPending,
      migrationPlan,
      transferProgress,
      transferLogs,
      transferDone,
      systemLayerResult,
      rollbackResult,
      resumeOnlineResult,
      errorBanner,
      interruptedSessionId,
      selectRole,
      refreshInitialState,
      startDiscovery,
      stopDiscovery,
      connectManualIp,
      selectPeerAndPair,
      startPairing,
      submitPin,
      resumeInterruptedSession,
      refreshMigrationPlan,
      closeRunningApps,
      submitPlanToReceiver,
      confirmAndStartTransfer,
      rejectTransfer,
      pauseTransfer,
      resumeTransfer,
      executeSystemLayer,
      rollbackSession,
      resumeOnlineSession,
      clearRollbackResult,
      clearResumeOnlineResult,
      setError,
      resetWizard,
    ],
  );

  return createElement(WizardContext.Provider, { value }, children);
}

export function useWizardStore(): WizardContextValue {
  const ctx = useContext(WizardContext);
  if (ctx === null) {
    throw new Error("useWizardStore must be used inside <WizardProvider>");
  }
  return ctx;
}
