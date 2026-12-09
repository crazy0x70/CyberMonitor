import { useEffect, useMemo, useRef, useState } from "react";
import { AdminPageHeader } from "@/components/admin-page-header";
import { AdminKVField } from "@/components/admin-kv-field";
import {
  AdminGroupedCard,
  AdminGroupedFieldRow,
  AdminSectionPanel,
} from "@/components/admin-section-panel";
import { AdminSaveBar } from "@/components/admin-save-bar";
import { AdminDataTable, type AdminDataTableColumn } from "@/components/admin-data-table";
import { AdminDrawer } from "@/components/admin-drawer";
import { AdminEmptyState } from "@/components/admin-empty-state";
import { SensitiveInput } from "@/components/sensitive-input";
import {
  Badge,
  Button,
  Input,
  InputArea,
  Select,
  Switch,
} from "@cloudflare/kumo";
import {
  CheckCircleIcon,
  PlusIcon,
  QuestionIcon,
  StackIcon,
  TrashIcon,
  XCircleIcon,
} from "@phosphor-icons/react";
import {
  draftSignature,
  useAsyncAction,
  useDirtyNotification,
  useDraftReconcile,
} from "@/lib/admin-hooks";
import { toast } from "@/lib/kumo-toast";
import { cn } from "@/lib/utils";
import {
  adminDrawerSectionTitleClass,
  adminHelpTextClass,
  adminNarrowPageShellClass,
} from "@/lib/admin-ui";
import { AdminApiError } from "@/lib/admin-api";
import { getErrorMessage } from "@/lib/admin-format";
import type { AIProviderConfig, SettingsUpdate, SettingsView } from "@/lib/admin-types";

export interface AIProviderProps {
  settings: SettingsView | null;
  onDirtyChange?: (dirty: boolean) => void;
  saving?: boolean;
  onSave: (payload: SettingsUpdate) => Promise<SettingsView>;
  onTestProvider: (
    provider: string,
    config: AIProviderConfig | null,
    signal?: AbortSignal,
  ) => Promise<void>;
  onFetchModels: (
    provider: string,
    config: AIProviderConfig | null,
    signal?: AbortSignal,
  ) => Promise<string[]>;
}

type ProviderStatus = "unconfigured" | "unverified" | "verified";

type ProviderDraft = {
  id: string;
  name: string;
  provider: "openai" | "openai_compatible";
  apiKey: string;
  baseURL: string;
  model: string;
  allowPrivateBaseURL: boolean;
  models: string[];
  status: ProviderStatus;
  keyConfigured: boolean;
};

function resolveStatus(config: AIProviderConfig | undefined) {

  if (!config?.api_key_set) return "unconfigured" as const;
  return "unverified" as const;
}

function isBuiltinProviderLabel(label: string) {
  return (
    label === "新兼容服务商" ||
    label === "OpenAI 兼容" ||
    /^兼容服务商 \d+$/.test(label)
  );
}

function providerLabel(provider: string, fallback = "") {
  if (provider === "openai") return "OpenAI";
  if (provider.startsWith("openai_compatible")) return fallback || "OpenAI 兼容";
  return provider;
}

function makeProviderDrafts(settings: SettingsView | null): ProviderDraft[] {
  const ai = settings?.ai_settings || {};
  const compatibles = Array.isArray(ai.openai_compatibles) ? ai.openai_compatibles : [];

  const drafts: ProviderDraft[] = [
    {
      id: "openai",
      name: "OpenAI",
      provider: "openai",
      apiKey: ai.openai?.api_key || "",
      baseURL: ai.openai?.base_url || "",
      model: ai.openai?.model || "",
      allowPrivateBaseURL: Boolean(ai.openai?.allow_private_base_url),
      models: [],
      status: resolveStatus(ai.openai),
      keyConfigured: Boolean(ai.openai?.api_key_set),
    },
  ];

  compatibles.forEach((item, index) => {
    drafts.push({
      id: item.id || `compatible-${index}`,
      name: item.name || `兼容服务商 ${index + 1}`,
      provider: "openai_compatible",
      apiKey: item.api_key || "",
      baseURL: item.base_url || "",
      model: item.model || "",
      allowPrivateBaseURL: Boolean(item.allow_private_base_url),
      models: [],
      status: resolveStatus(item),
      keyConfigured: Boolean(item.api_key_set),
    });
  });

  return drafts;
}

type ProviderFormState = {
  name: string;
  apiKey: string;
  baseURL: string;
  model: string;
  allowPrivateBaseURL: boolean;
};

function toConfig(item: ProviderDraft): AIProviderConfig {
  return {
    api_key: item.apiKey.trim(),
    base_url: item.baseURL.trim(),
    model: item.model.trim(),
    allow_private_base_url: item.allowPrivateBaseURL,
  };
}

function toTestConfig(item: ProviderDraft): AIProviderConfig | null {
  if (!item.apiKey.trim() && item.keyConfigured) {
    return null;
  }
  return toConfig(item);
}

function toProviderValue(item: ProviderDraft) {
  return item.provider === "openai_compatible" ? `openai_compatible:${item.id}` : item.provider;
}

function resolveProviderSelection(options: Array<{ value: string }>, currentValue: string) {
  if (options.some((item) => item.value === currentValue)) {
    return currentValue;
  }
  return options[0]?.value || "openai";
}

type AISettingsDraft = {
  providers: ProviderDraft[];
  commandProvider: string;
  prompt: string;
};

function makeAISettingsDraft(settings: SettingsView | null): AISettingsDraft {
  const providers = makeProviderDrafts(settings);
  const commandProvider = resolveProviderSelection(
    providers.map((item) => ({ value: toProviderValue(item) })),
    settings?.ai_settings?.command_provider || "openai",
  );
  return {
    providers,
    commandProvider,
    prompt: settings?.ai_settings?.prompt || "",
  };
}

function projectAISettingsDraft(draft: AISettingsDraft) {
  return {
    commandProvider: draft.commandProvider,
    prompt: draft.prompt,
    providers: draft.providers.map((item) => ({
      id: item.id,
      name: item.name,
      provider: item.provider,
      apiKey: item.apiKey,
      baseURL: item.baseURL,
      model: item.model,
      allowPrivateBaseURL: item.allowPrivateBaseURL,
    })),
  };
}

function renderStatusBadge(status: ProviderStatus) {
  switch (status) {
    case "verified":
      return (
        <Badge variant="success" icon={<CheckCircleIcon aria-hidden="true" />}>
          已验证可用
        </Badge>
      );
    case "unverified":
      return (
        <Badge variant="warning" icon={<QuestionIcon aria-hidden="true" />}>
          已配置未验证
        </Badge>
      );
    default:
      return (
        <Badge variant="secondary" icon={<XCircleIcon aria-hidden="true" />}>
          未配置
        </Badge>
      );
  }
}

const providerTableColumns: ReadonlyArray<AdminDataTableColumn<ProviderDraft>> = [
  {
    key: "name",
    label: "名称",
    render: (item) => (
      <span
        className="text-sm font-medium text-kumo-default"
        data-admin-i18n-skip={item.name && !isBuiltinProviderLabel(item.name) ? true : undefined}
      >
        {item.name}
      </span>
    ),
  },
  {
    key: "endpoint",
    label: "端点",
    mono: true,
    render: (item) => (
      <span
        className={cn(
          "block max-w-[18rem] truncate text-kumo-subtle lg:max-w-[28rem]",
          !item.baseURL && "font-sans",
        )}
        title={item.baseURL || "未设置 Base URL"}
        data-admin-i18n-skip={item.baseURL ? true : undefined}
      >
        {item.baseURL || "未设置 Base URL"}
      </span>
    ),
  },
  {
    key: "model",
    label: "模型",
    mono: true,
    render: (item) => (
      <span data-admin-i18n-skip={item.model ? true : undefined}>{item.model || "--"}</span>
    ),
  },
  {
    key: "status",
    label: "状态",
    render: (item) => renderStatusBadge(item.status),
  },
];

export default function AIProvider({
  settings,
  onDirtyChange,
  saving: externalSaving = false,
  onSave,
  onTestProvider,
  onFetchModels,
}: AIProviderProps) {
  const [providers, setProviders] = useState<ProviderDraft[]>(() => makeAISettingsDraft(settings).providers);
  const [commandProvider, setCommandProvider] = useState(() => makeAISettingsDraft(settings).commandProvider);
  const [prompt, setPrompt] = useState(() => makeAISettingsDraft(settings).prompt);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [fetchingModelsId, setFetchingModelsId] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);
  const [isDialogOpen, setIsDialogOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [providerForm, setProviderForm] = useState({
    name: "",
    apiKey: "",
    baseURL: "",
    model: "",
    allowPrivateBaseURL: false,
  });
  const drawerBaselineRef = useRef("");
  const isBusy = isSaving || externalSaving || testingId !== null || fetchingModelsId !== null;
  const isDrawerDirty =
    isDialogOpen && editingId !== null && JSON.stringify(providerForm) !== drawerBaselineRef.current;
  // settings 尚未加载成功时草稿为空，保存会整份覆盖 ai_settings；settings===null 一律禁止保存。
  const settingsLoaded = settings !== null;

  const currentDraftSignature = useMemo(
    () => draftSignature(projectAISettingsDraft({ providers, commandProvider, prompt })),
    [commandProvider, prompt, providers],
  );

  // A-03：接收 useDraftReconcile 第三个返回值 discard（保存条「放弃修改」），
  // 其余签名化脏检测逻辑不动。
  const [sourceSignature, absorbSourceSignature, discard] = useDraftReconcile({
    draftSignature: currentDraftSignature,
    nextSourceSignature: draftSignature(projectAISettingsDraft(makeAISettingsDraft(settings))),
    isBusy: isBusy || isDrawerDirty,
    resetDraft: () => {
      const draft = makeAISettingsDraft(settings);
      setProviders(draft.providers);
      setCommandProvider(draft.commandProvider);
      setPrompt(draft.prompt);
      setIsDialogOpen(false);
      setEditingId(null);
    },
    warningText: "服务端 AI 配置已更新，当前未保存修改已保留。",
  });

  const isDirty = currentDraftSignature !== sourceSignature;
  useDirtyNotification(onDirtyChange, isDirty || isDrawerDirty);

  const savedCompatibleIDs = useMemo(
    () => new Set((settings?.ai_settings?.openai_compatibles || []).map((item) => item.id)),
    [settings],
  );

  const toProviderRequestKey = (item: ProviderDraft) => {
    if (item.provider !== "openai_compatible") {
      return item.provider;
    }
    return savedCompatibleIDs.has(item.id) ? `openai_compatible:${item.id}` : "openai_compatible";
  };

  const endpointEditNeedsSave = (item: ProviderDraft, includeModel = true) => {
    if (!item.keyConfigured || item.apiKey.trim()) {
      return false;
    }
    const source =
      item.provider === "openai"
        ? settings?.ai_settings?.openai
        : settings?.ai_settings?.openai_compatibles?.find((entry) => entry.id === item.id);
    if (!source) {
      return false;
    }
    return (
      item.baseURL.trim() !== (source.base_url || "").trim() ||
      (includeModel && item.model.trim() !== (source.model || "").trim()) ||
      item.allowPrivateBaseURL !== Boolean(source.allow_private_base_url)
    );
  };

  const providerOptions = useMemo(() => {
    return providers.map((item) => ({
      value: toProviderValue(item),
      label: providerLabel(item.provider, item.name),

      configured: Boolean(item.apiKey) || item.keyConfigured,
      status: item.status,
    }));
  }, [providers]);

  useEffect(() => {
    if (isBusy) {
      return;
    }
    const nextCommand = resolveProviderSelection(providerOptions, commandProvider);
    if (nextCommand !== commandProvider) {

      setCommandProvider(nextCommand);
    }
  }, [commandProvider, isBusy, providerOptions]);

  const setProviderDrafts = (updater: (current: ProviderDraft[]) => ProviderDraft[]) => {
    setProviders(updater);
  };

  const requestAbortRef = useRef<AbortController | null>(null);
  const pendingNewProviderIdRef = useRef<string | null>(null);
  const abortActiveRequest = () => {
    if (requestAbortRef.current) {
      requestAbortRef.current.abort();
      requestAbortRef.current = null;
    }
  };

  useEffect(() => () => abortActiveRequest(), []);

  const openProviderDialog = (item: ProviderDraft) => {
    if (isBusy) {
      return;
    }
    dialogSessionRef.current += 1;
    const nextForm = {
      name: item.name,
      apiKey: item.apiKey,
      baseURL: item.baseURL,
      model: item.model,
      allowPrivateBaseURL: item.allowPrivateBaseURL,
    };
    drawerBaselineRef.current = JSON.stringify(nextForm);
    setEditingId(item.id);
    setVerifiedSnapshot(null);
    setVerifiedScope(null);
    setProviderForm(nextForm);
    setIsDialogOpen(true);
  };

  const closeProviderDialog = () => {
    abortActiveRequest();
    dialogSessionRef.current += 1;
    const pendingId = pendingNewProviderIdRef.current;
    if (pendingId !== null) {
      pendingNewProviderIdRef.current = null;
      setProviderDrafts((current) => current.filter((item) => item.id !== pendingId));
    }
    setTestingId(null);
    setFetchingModelsId(null);
    setIsDialogOpen(false);
    setEditingId(null);
    setVerifiedSnapshot(null);
    setVerifiedScope(null);
  };

  const updateProviderFormField = (field: keyof ProviderFormState, value: string) => {
    if (isBusy) {
      return;
    }
    setProviderForm((current) => ({ ...current, [field]: value }));

    if (field !== "name") {
      setVerifiedSnapshot(null);
      setVerifiedScope(null);
    }
  };

  const updateProviderAllowPrivateForm = (value: boolean) => {
    if (isBusy) {
      return;
    }
    setProviderForm((current) => ({ ...current, allowPrivateBaseURL: value }));

    setVerifiedSnapshot(null);
    setVerifiedScope(null);
  };

  const applyProviderForm = () => {
    if (isBusy || editingId === null) {
      return;
    }
    updateProviderInput(editingId, "name", providerForm.name);
    updateProviderInput(editingId, "apiKey", providerForm.apiKey);
    updateProviderInput(editingId, "baseURL", providerForm.baseURL);
    updateProviderInput(editingId, "model", providerForm.model);
    updateProviderAllowPrivate(editingId, providerForm.allowPrivateBaseURL);
    if (verifiedSnapshot && verifiedScope === editingId) {
      const earned = { ...providerForm };
      const matchesSnapshot =
        earned.apiKey === verifiedSnapshot.apiKey &&
        earned.baseURL === verifiedSnapshot.baseURL &&
        earned.model === verifiedSnapshot.model &&
        earned.allowPrivateBaseURL === verifiedSnapshot.allowPrivateBaseURL;
      if (matchesSnapshot) {
        updateProviderDraft(editingId, (current) => ({ ...current, status: "verified" }));
      }
    }
    pendingNewProviderIdRef.current = null;
    closeProviderDialog();
  };

  const updateProviderDraft = (
    id: string,
    updater: (current: ProviderDraft) => ProviderDraft,
  ) => {
    setProviderDrafts((current) => current.map((item) => (item.id === id ? updater(item) : item)));
  };

  const updateProviderInput = (
    id: string,
    field: "name" | "apiKey" | "baseURL" | "model",
    value: string,
  ) => {
    if (isBusy) {
      return;
    }
    updateProviderDraft(id, (current) => {
      if (field === "name") {
        return { ...current, name: value };
      }
      if (field === "apiKey") {
        if (value === current.apiKey) {
          return current;
        }
        return {
          ...current,
          apiKey: value,
          status: value ? "unverified" : current.keyConfigured ? current.status : "unconfigured",
        };
      }
      // 仅在端点或模型实际变更时回退为 unverified，避免重开已验证服务商直接点「完成」丢失验证态。
      if (value === current[field]) {
        return current;
      }
      const configured = Boolean(current.apiKey.trim()) || current.keyConfigured;
      const next = {
        ...current,
        status: configured ? "unverified" : current.status,
      };
      return field === "baseURL"
        ? { ...next, baseURL: value }
        : { ...next, model: value };
    });
  };

  const updateProviderAllowPrivate = (id: string, value: boolean) => {
    if (isBusy) {
      return;
    }
    updateProviderDraft(id, (current) => {
      if (value === current.allowPrivateBaseURL) {
        return current;
      }
      const configured = Boolean(current.apiKey.trim()) || current.keyConfigured;
      return {
        ...current,
        allowPrivateBaseURL: value,
        status: configured ? "unverified" : current.status,
      };
    });
  };

  const addCompatible = () => {
    if (isBusy) {
      return;
    }
    const nextProvider: ProviderDraft = {
      id: `compatible-${Date.now()}`,
      name: "新兼容服务商",
      provider: "openai_compatible",
      apiKey: "",
      baseURL: "",
      model: "",
      allowPrivateBaseURL: false,
      models: [],
      keyConfigured: false,
      status: "unconfigured",
    };
    pendingNewProviderIdRef.current = nextProvider.id;
    setProviderDrafts((current) => [...current, nextProvider]);
    openProviderDialog(nextProvider);
  };

  const removeCompatible = (id: string) => {
    if (isBusy) {
      return;
    }
    const removingSelectedProvider = commandProvider === `openai_compatible:${id}`;

    const nextDrafts = providers.filter((item) => item.id !== id);
    if (removingSelectedProvider) {
      setCommandProvider(
        resolveProviderSelection(nextDrafts.map((item) => ({ value: toProviderValue(item) })), ""),
      );
    }
    setProviderDrafts(() => nextDrafts);
  };

  const runAction = useAsyncAction();

  const [verifiedSnapshot, setVerifiedSnapshot] = useState<ProviderFormState | null>(null);
  const [verifiedScope, setVerifiedScope] = useState<string | null>(null);
  const dialogSessionRef = useRef(0);

  const handleTest = (item: ProviderDraft) => {
    if (isBusy) {
      return;
    }
    if (endpointEditNeedsSave(item, true)) {
      toast.warning("端点或模型有未保存修改，请先保存后再测试。");
      return;
    }
    const session = dialogSessionRef.current;
    abortActiveRequest();
    const controller = new AbortController();
    requestAbortRef.current = controller;
    setTestingId(item.id);
    void (async () => {
      try {
        await onTestProvider(toProviderRequestKey(item), toTestConfig(item), controller.signal);
        if (controller.signal.aborted || session !== dialogSessionRef.current) {
          return;
        }
        toast.success(`${item.name} 验证成功`);
        setVerifiedSnapshot({
          name: item.name,
          apiKey: item.apiKey,
          baseURL: item.baseURL,
          model: item.model,
          allowPrivateBaseURL: item.allowPrivateBaseURL,
        });
        setVerifiedScope(item.id);
      } catch (error) {
        if (
          controller.signal.aborted ||
          (error instanceof Error && error.name === "AbortError")
        ) {
          return;
        }
        if (!(error instanceof AdminApiError && error.status === 401)) {
          toast.error(getErrorMessage(error, "验证失败"));
        }
      } finally {
        if (requestAbortRef.current === controller) {
          requestAbortRef.current = null;
        }
        setTestingId((current) => (current === item.id ? null : current));
      }
    })();
  };

  const handleFetchModels = (item: ProviderDraft) => {
    if (isBusy) {
      return;
    }
    if (endpointEditNeedsSave(item, false)) {
      toast.warning("端点或模型有未保存修改，请先保存后再获取模型。");
      return;
    }
    const sessionAtStart = dialogSessionRef.current;
    abortActiveRequest();
    const controller = new AbortController();
    requestAbortRef.current = controller;
    setFetchingModelsId(item.id);
    void (async () => {
      try {
        const models = await onFetchModels(
          toProviderRequestKey(item),
          toTestConfig(item),
          controller.signal,
        );
        if (controller.signal.aborted || sessionAtStart !== dialogSessionRef.current) {
          return;
        }
        toast.success(`${item.name} 模型列表已刷新`);
        updateProviderDraft(item.id, (current) => ({ ...current, models }));
        if (models.length > 0 && !item.model) {
          setProviderForm((current) => ({ ...current, model: models[0] }));
        }
      } catch (error) {
        if (
          controller.signal.aborted ||
          (error instanceof Error && error.name === "AbortError")
        ) {
          return;
        }
        if (!(error instanceof AdminApiError && error.status === 401)) {
          toast.error(getErrorMessage(error, "获取模型列表失败"));
        }
      } finally {
        if (requestAbortRef.current === controller) {
          requestAbortRef.current = null;
        }
        setFetchingModelsId((current) => (current === item.id ? null : current));
      }
    })();
  };

  const editingItem = providers.find((item) => item.id === editingId) ?? null;
  const editingDrawerStatus: ProviderStatus = (() => {
    if (!editingItem) {
      return "unconfigured";
    }
    if (
      verifiedSnapshot &&
      verifiedScope === editingItem.id &&
      providerForm.apiKey === verifiedSnapshot.apiKey &&
      providerForm.baseURL === verifiedSnapshot.baseURL &&
      providerForm.model === verifiedSnapshot.model &&
      providerForm.allowPrivateBaseURL === verifiedSnapshot.allowPrivateBaseURL
    ) {
      return "verified";
    }
    const connectionChanged =
      providerForm.apiKey !== editingItem.apiKey ||
      providerForm.baseURL !== editingItem.baseURL ||
      providerForm.model !== editingItem.model ||
      providerForm.allowPrivateBaseURL !== editingItem.allowPrivateBaseURL;
    if (editingItem.status === "verified" && connectionChanged) {
      return !providerForm.apiKey.trim() && !editingItem.keyConfigured
        ? "unconfigured"
        : "unverified";
    }
    return editingItem.status;
  })();
  const formItem: ProviderDraft | null = editingItem
    ? { ...editingItem, name: providerForm.name, apiKey: providerForm.apiKey, baseURL: providerForm.baseURL, model: providerForm.model, allowPrivateBaseURL: providerForm.allowPrivateBaseURL }
    : null;

  const handleSave = () => {
    if (isBusy || !settingsLoaded) {
      return;
    }
    const submittedById = new Map(providers.map((item) => [item.id, item]));
    const openai = providers.find((item) => item.provider === "openai");
    const compatibles = providers.filter((item) => item.provider === "openai_compatible");
    void runAction({
      action: () =>
        onSave({
          ai_settings: {
            command_provider: commandProvider,
            prompt,
            openai: openai ? toConfig(openai) : {},
            openai_compatibles: compatibles.map((item) => ({
              id: item.id,
              name: item.name.trim(),
              ...toConfig(item),
            })),
          },
        }),
      fallbackError: "保存 AI 配置失败",
      successToast: "运维助手配置已保存",
      onSuccess: (savedSettings) => {
        const canonicalDraft = makeAISettingsDraft(savedSettings);
        const mergedProviders = canonicalDraft.providers.map((nextItem) => {
          const prev = submittedById.get(nextItem.id);
          if (!prev) {
            return nextItem;
          }
          const configUnchanged =
            prev.baseURL.trim() === nextItem.baseURL.trim() &&
            prev.model.trim() === nextItem.model.trim() &&
            prev.allowPrivateBaseURL === nextItem.allowPrivateBaseURL &&
            (nextItem.keyConfigured || (!prev.apiKey.trim() && !prev.keyConfigured));
          if (!configUnchanged) {
            return nextItem;
          }
          return {
            ...nextItem,
            models: prev.models,
            status:
              prev.status === "verified" && nextItem.keyConfigured
                ? "verified"
                : nextItem.status,
          };
        });
        setProviders(mergedProviders);
        setCommandProvider(canonicalDraft.commandProvider);
        setPrompt(canonicalDraft.prompt);
        absorbSourceSignature(
          draftSignature(
            projectAISettingsDraft({
              ...canonicalDraft,
              providers: mergedProviders,
            }),
          ),
        );
      },
      setBusy: setIsSaving,
    });
  };

  return (
    // E-03：设置页窄版外壳（页头、表单、表格同宽 880px）；A-12：保存入口移入浮动保存条，
    // isDirty 为假时页头不显示保存按钮（0.1.2）。F6：无分区单页，依次渲染
    // 「助手设置」「服务商」两张分组卡片，顶部不再放统计卡。
    <div className={adminNarrowPageShellClass}>
      <AdminPageHeader
        title="运维助手"
        description="通过 Telegram /ai 命令，用自然语言查询节点状态。"
      />

      <div className="space-y-8">
        <AdminSectionPanel label="助手设置">
          <AdminGroupedCard>
            <AdminGroupedFieldRow label="指令服务商" htmlFor="ai-command-provider">
              <Select
                id="ai-command-provider"
                aria-label="指令服务商"
                value={commandProvider}
                disabled={isBusy}
                placeholder="选择命令服务商…"
                className="w-full sm:w-56"
                onValueChange={(value) => {
                  if (isBusy || value === null) {
                    return;
                  }
                  setCommandProvider(value);
                }}
                renderValue={(value) => {
                  const option = providerOptions.find((item) => item.value === value);
                  if (!option) {
                    return null;
                  }
                  return (
                    <>
                      <span
                        data-admin-i18n-skip={
                          !isBuiltinProviderLabel(option.label) ? true : undefined
                        }
                      >
                        {option.label}
                      </span>
                      {option.configured ? null : <span>（未配置）</span>}
                    </>
                  );
                }}
              >
                {providerOptions.map((item) => (
                  <Select.Option key={`command-${item.value}`} value={item.value}>
                    <span
                      data-admin-i18n-skip={!isBuiltinProviderLabel(item.label) ? true : undefined}
                    >
                      {item.label}
                    </span>
                    {item.configured ? null : <span>（未配置）</span>}
                  </Select.Option>
                ))}
              </Select>
            </AdminGroupedFieldRow>
            <AdminGroupedFieldRow label="运维提示词" htmlFor="ai-prompt">
              <InputArea
                id="ai-prompt"
                aria-label="运维提示词"
                className="min-h-24 max-h-40 w-full resize-y leading-relaxed"
                value={prompt}
                onChange={(event) => {
                  if (isBusy) {
                    return;
                  }
                  setPrompt(event.target.value);
                }}
                disabled={isBusy}
                placeholder="例如：请重点关注网络流量、下载量与离线情况…"
              />
            </AdminGroupedFieldRow>
          </AdminGroupedCard>
        </AdminSectionPanel>

        <AdminSectionPanel
          label="服务商"
          actions={
            <Button
              variant="secondary"
              icon={<PlusIcon className="size-3.5" aria-hidden="true" />}
              onClick={addCompatible}
              disabled={isBusy}
            >
              新增兼容服务商
            </Button>
          }
        >
          <AdminDataTable
            ariaLabel="服务商列表"
            columns={providerTableColumns}
            rows={providers}
            rowKey={(item) => item.id}
            onRowClick={(item) => openProviderDialog(item)}
            emptyLabel={
              // A-16 / 0.1.2：空态用 AdminEmptyState，按钮复用页头「新增兼容服务商」
              // 同一个 onClick（addCompatible），不新增逻辑。
              <AdminEmptyState
                icon={<StackIcon aria-hidden="true" />}
                title="还没有服务商"
                description="新增一个 OpenAI 兼容服务商后，可在对话指令中调用它分析节点状态。"
                action={
                  <Button
                    variant="primary"
                    icon={<PlusIcon className="size-4" aria-hidden="true" />}
                    onClick={addCompatible}
                    disabled={isBusy}
                  >
                    新增兼容服务商
                  </Button>
                }
              />
            }
          />
        </AdminSectionPanel>
      </div>

      {isDirty ? (
        // A-12：保存入口移入浮动保存条；handleSave 与禁用条件复用原有逻辑，只改呈现位置。
        // A-03：左侧「放弃修改」带二次确认（D-07），确认后回到服务端当前配置。
        <AdminSaveBar
          saving={isSaving || externalSaving}
          disabled={isBusy || !settingsLoaded}
          onSave={handleSave}
          onDiscard={discard}
        />
      ) : null}

      <AdminDrawer
        open={isDialogOpen && editingItem !== null}
        onOpenChange={(open) => {
          if (!open && !isSaving && !externalSaving) {
            if (isDrawerDirty) {
              toast.warning("服务商配置有未保存修改，请点击「完成」或「取消」。");
              return;
            }
            closeProviderDialog();
          }
        }}
        title={
          editingItem ? (
            <span className="flex flex-wrap items-center gap-2">
              <span
                data-admin-i18n-skip={
                  !isBuiltinProviderLabel(providerForm.name || editingItem.name) ? true : undefined
                }
              >
                {providerForm.name || editingItem.name}
              </span>
              {renderStatusBadge(editingDrawerStatus)}
            </span>
          ) : (
            "编辑服务商"
          )
        }
        description={
          editingItem ? (
            <span className="inline-flex items-center gap-1">
              <span>服务商类型：</span>
              <span
                data-admin-i18n-skip={
                  !isBuiltinProviderLabel(providerLabel(editingItem.provider, editingItem.name))
                    ? true
                    : undefined
                }
              >
                {providerLabel(editingItem.provider, editingItem.name)}
              </span>
            </span>
          ) : undefined
        }
        footer={
          editingItem ? (
            <div className="flex flex-wrap items-center justify-between gap-2">
              {editingItem.provider === "openai_compatible" ? (
                <Button
                  variant="secondary-destructive"
                  icon={<TrashIcon className="size-4" aria-hidden="true" />}
                  className="min-w-[92px] justify-center px-4"
                  onClick={() => {
                    removeCompatible(editingItem.id);
                    closeProviderDialog();
                  }}
                  disabled={isBusy}
                >
                  删除
                </Button>
              ) : (
                <span />
              )}
              <div className="ml-auto flex gap-2">
                <Button
                  variant="secondary"
                  className="min-w-[84px] justify-center px-4"
                  onClick={closeProviderDialog}
                  disabled={isSaving || externalSaving}
                >
                  取消
                </Button>
                <Button
                  variant="primary"
                  className="min-w-[84px] justify-center px-4"
                  onClick={applyProviderForm}
                  disabled={isBusy}
                >
                  完成
                </Button>
              </div>
            </div>
          ) : null
        }
      >
        {editingItem && formItem ? (
          <>
            <section>
              <h3 className={adminDrawerSectionTitleClass}>
                基础信息
              </h3>
              <AdminKVField label="显示名称" htmlFor="provider-display-name">
                <Input
                  id="provider-display-name"
                  aria-label="显示名称"
                  className="w-full"
                  autoComplete="off"
                  value={providerForm.name}
                  disabled={isBusy || editingItem.provider === "openai"}
                  onChange={(event) => updateProviderFormField("name", event.target.value)}
                />
              </AdminKVField>
              <AdminKVField label="API Key" htmlFor="provider-api-key">
                <SensitiveInput
                  key={editingItem.id}
                  id="provider-api-key"
                  aria-label="API Key"
                  className="data-text w-full"
                  autoComplete="new-password"
                  spellCheck={false}
                  value={providerForm.apiKey}
                  disabled={isBusy}
                  onValueChange={(value) => updateProviderFormField("apiKey", value)}
                  placeholder={editingItem.keyConfigured ? "已配置（留空保持不变）" : "sk-…"}
                />
              </AdminKVField>
            </section>

            <section>
              <h3 className={adminDrawerSectionTitleClass}>
                接入参数
              </h3>
              <AdminKVField label="Base URL" htmlFor="provider-base-url">
                <Input
                  id="provider-base-url"
                  aria-label="Base URL"
                  className="w-full"
                  type="url"
                  autoComplete="off"
                  inputMode="url"
                  spellCheck={false}
                  value={providerForm.baseURL}
                  disabled={isBusy}
                  onChange={(event) => updateProviderFormField("baseURL", event.target.value)}
                />
              </AdminKVField>
              <AdminKVField label="内网地址" htmlFor="provider-allow-private">
                <div className="flex flex-col gap-1.5">
                  <div className="flex min-h-9 items-center gap-2.5">
                    <Switch
                      id="provider-allow-private"
                      aria-label="允许访问内网 / 环回地址"
                      size="base"
                      checked={providerForm.allowPrivateBaseURL}
                      disabled={isBusy}
                      onCheckedChange={updateProviderAllowPrivateForm}
                    />
                    <span className="text-sm text-kumo-default">
                      允许访问内网 / 环回地址
                    </span>
                  </div>
                  <p className={adminHelpTextClass}>
                    默认禁止指向私网、环回、链路本地等地址，以防借 API Key 探测内网。自建内网 LLM
                    网关（如 10.x 上的 vLLM / ollama）需显式开启。
                  </p>
                </div>
              </AdminKVField>
              <AdminKVField label="模型" htmlFor="provider-model">
                <div className="space-y-1.5">
                  <Input
                    id="provider-model"
                    aria-label="模型"
                    className="data-text w-full"
                    list="provider-models"
                    autoComplete="off"
                    spellCheck={false}
                    value={providerForm.model}
                    disabled={isBusy}
                    onChange={(event) => updateProviderFormField("model", event.target.value)}
                  />
                  <datalist id="provider-models">
                    {editingItem.models.map((model) => (
                      <option key={model} value={model} />
                    ))}
                  </datalist>
                  <p className={adminHelpTextClass}>
                    {editingItem.models.length > 0
                      ? `已缓存 ${editingItem.models.length} 个模型候选`
                      : "尚未获取模型列表"}
                  </p>
                </div>
              </AdminKVField>
            </section>

            <section>
              <h3 className={adminDrawerSectionTitleClass}>
                连接验证
              </h3>
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="secondary"
                  loading={fetchingModelsId === editingItem.id}
                  onClick={() => handleFetchModels(formItem)}
                  disabled={isBusy}
                >
                  {fetchingModelsId === editingItem.id ? "获取中…" : "获取模型列表"}
                </Button>
                <Button
                  variant="secondary"
                  loading={testingId === editingItem.id}
                  onClick={() => handleTest(formItem)}
                  disabled={isBusy}
                >
                  {testingId === editingItem.id ? "验证中…" : "测试连接"}
                </Button>
              </div>
              <p className={adminHelpTextClass}>
                验证与获取模型使用当前抽屉内的端点与密钥；端点改动需先完成并保存后再验证存储密钥。
              </p>
            </section>
          </>
        ) : null}
      </AdminDrawer>
    </div>
  );
}
