import { useState } from 'preact/hooks';
import { apiPost } from '../api';
import { useToast } from '../components/Toast';
import type {
  AdminState,
  CaptureErrorInfo,
  PendingApproval,
  PendingPeerPairRequest,
  WebViewerInfo,
} from '../types';

interface BannersAndPendingProps {
  state: AdminState;
  onRefresh: () => Promise<void>;
  onOpenConfigCard: () => void;
}

type PendingDecision = 'allow_once' | 'allow_and_trust' | 'deny';
type AnnotRequestAction = 'grant' | 'deny';

interface ToastFeedback {
  text: string;
  kind: 'ok' | 'warn';
}

function computeBannerFlags(state: AdminState) {
  const caps = state.host.capabilities || {};
  const lastCapErr = state.host.last_capture_error || null;
  const isWin = state.host.os === 'windows';
  const needScreenRec =
    (!!caps.screen_recording_permission_required && !caps.screen_recording_granted) ||
    lastCapErr?.code === 'screen_recording_denied';
  const hasActiveWebController = (state.web_viewers || []).some((v) => v.can_control);
  const needAccessibility =
    (!!state.settings.allow_input || hasActiveWebController) &&
    !!caps.accessibility_permission_required &&
    !caps.accessibility_granted;
  const showCapErr = !!lastCapErr && lastCapErr.code !== 'screen_recording_denied';
  return { lastCapErr, isWin, needScreenRec, needAccessibility, showCapErr };
}

function formatPendingDecisionToast(decision: PendingDecision): ToastFeedback {
  if (decision === 'allow_and_trust') return { text: '已允许并永久信任该设备', kind: 'ok' };
  if (decision === 'allow_once') return { text: '已本次允许连接', kind: 'ok' };
  return { text: '已拒绝连接请求', kind: 'warn' };
}

function getPendingKindLabel(p: PendingApproval): string {
  if (p.is_web || p.kind === 'web' || p.transport === 'web') return '网页副屏';
  if (p.is_usb) return 'USB';
  return p.transport || 'Wi-Fi';
}

function ConfigCorruptBanner({ onOpenConfigCard }: { onOpenConfigCard: () => void }) {
  return (
    <div
      class="card"
      id="configCorruptBanner"
      style={{ borderColor: 'var(--danger)', background: 'rgba(248,81,73,.1)' }}
    >
      <div class="row" style={{ justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <strong style={{ color: 'var(--danger)' }}>配置文件解析失败（只读保护模式）</strong>
          <div style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '2px' }}>
            启动时磁盘 <code>idis.yaml</code> 存在语法错误，已停止自动写入以免覆盖原有数据。请展开配置文件卡片修复原始文件后保存，或修复磁盘文件后点击重载。
          </div>
        </div>
        <button type="button" class="warn" onClick={onOpenConfigCard}>前往修复</button>
      </div>
    </div>
  );
}

function ScreenRecordingWarnBanner({
  isWin,
  executablePath,
  onRequestPermission,
}: {
  isWin: boolean;
  executablePath: string;
  onRequestPermission: (kind: string) => Promise<void>;
}) {
  return (
    <div
      class="card"
      id="screenRecordingWarnBanner"
      style={{ borderColor: 'var(--danger)', background: 'rgba(248,81,73,.1)' }}
    >
      <div class="row" style={{ justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}>
        <div style={{ flex: 1, minWidth: '260px' }}>
          <strong style={{ color: 'var(--danger)' }} id="screenRecordingWarnTitle">
            {isWin
              ? 'Windows 未安装系统服务时，必须在本地可交互桌面运行'
              : '需要授予 macOS「屏幕录制」权限才能投屏'}
          </strong>
          <div
            style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '4px', lineHeight: 1.6 }}
            id="screenRecordingWarnDetail"
          >
            {isWin ? (
              <>
                检测到 <code>idis</code> 当前处于非交互会话（Session 0 / 非 WinSta0），无法抓取用户桌面。建议在管理员 PowerShell 运行{' '}
                <code>idis daemon install -- --web --web-bind 0.0.0.0:8787</code>，或在本地已登录桌面终端直接启动。
              </>
            ) : (
              <>
                请前往主机「系统设置 → 隐私与安全性 → 屏幕录制」，勾选启动 <code>idis</code> 的终端应用或{' '}
                <code id="screenRecExePath">{executablePath}</code>
                （升级新版本后如已勾选，请先关闭再重新打开），完成后重启 <code>idis</code>。
              </>
            )}
          </div>
        </div>
        <div class="row" style={{ gap: '8px' }}>
          {!isWin && (
            <button
              type="button"
              class="primary"
              id="btnOpenScreenRecSettings"
              onClick={() => void onRequestPermission('screen_recording')}
            >
              打开屏幕录制设置
            </button>
          )}
          <button type="button" onClick={() => void onRequestPermission('recheck')}>重新检测权限</button>
        </div>
      </div>
    </div>
  );
}

function CaptureErrorBanner({
  lastCapErr,
  onRequestPermission,
}: {
  lastCapErr: CaptureErrorInfo;
  onRequestPermission: (kind: string) => Promise<void>;
}) {
  return (
    <div
      class="card"
      id="captureErrorBanner"
      style={{ borderColor: 'var(--warn)', background: 'rgba(210,153,34,.1)' }}
    >
      <div class="row" style={{ justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}>
        <div style={{ flex: 1, minWidth: '260px' }}>
          <strong style={{ color: 'var(--warn)' }}>最近一次屏幕采集启动失败</strong>
          <div style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '3px' }} id="captureErrorDetail">
            {lastCapErr.message || lastCapErr.code || '未知采集错误'}
          </div>
        </div>
        <div class="row" style={{ gap: '8px' }}>
          <button type="button" onClick={() => void onRequestPermission('recheck')}>检测系统权限</button>
          <button type="button" onClick={() => void onRequestPermission('dismiss_capture_error')}>知道了</button>
        </div>
      </div>
    </div>
  );
}

function AccessibilityWarnBanner({
  onRequestPermission,
}: {
  onRequestPermission: (kind: string) => Promise<void>;
}) {
  return (
    <div
      class="card"
      id="accessibilityWarnBanner"
      style={{ borderColor: 'var(--warn)', background: 'rgba(210,153,34,.1)' }}
    >
      <div class="row" style={{ justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}>
        <div style={{ flex: 1, minWidth: '260px' }}>
          <strong style={{ color: 'var(--warn)' }}>尚未授予系统辅助功能权限</strong>
          <div style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '2px' }}>
            远程键鼠输入已开启，但系统未授予辅助功能权限，触摸与键盘事件将被系统忽略。请前往「系统设置 → 隐私与安全性 → 辅助功能」勾选终端或{' '}
            <code>idis</code>。
          </div>
        </div>
        <div class="row" style={{ gap: '8px' }}>
          <button type="button" class="warn" onClick={() => void onRequestPermission('accessibility')}>
            打开辅助功能设置
          </button>
          <button type="button" onClick={() => void onRequestPermission('recheck')}>重新检测</button>
        </div>
      </div>
    </div>
  );
}

function PendingApprovalRow({
  item: p,
  busy,
  onDecide,
}: {
  item: PendingApproval;
  busy: boolean;
  onDecide: (id: number, decision: PendingDecision) => Promise<void>;
}) {
  const kindLabel = getPendingKindLabel(p);
  return (
    <div
      class="row"
      style={{
        justifyContent: 'space-between',
        padding: '8px 10px',
        background: 'var(--panel)',
        border: '1px solid var(--border)',
        borderRadius: '8px',
      }}
    >
      <div>
        <strong>{p.name || '未命名设备'}</strong>{' '}
        <span class="badge info">{kindLabel}</span>{' '}
        {p.model && <span style={{ color: 'var(--muted)', fontSize: '12px' }}>{p.model}</span>}
        <div style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '2px' }}>
          来源 <code>{p.peer || p.addr || '-'}</code>
          {p.fingerprint && <> · 指纹 <code>{p.fingerprint}</code></>}
          {typeof p.waiting_secs === 'number'
            ? <> · 已等待 {p.waiting_secs}s</>
            : typeof p.remaining_secs === 'number'
              ? <> · 剩余 {p.remaining_secs}s</>
              : null}
        </div>
      </div>
      <div class="row">
        <button
          type="button"
          class="ok"
          disabled={busy}
          onClick={() => void onDecide(p.id, 'allow_and_trust')}
        >
          允许并信任
        </button>
        <button
          type="button"
          class="primary"
          disabled={busy}
          onClick={() => void onDecide(p.id, 'allow_once')}
        >
          本次允许
        </button>
        <button
          type="button"
          class="danger"
          disabled={busy}
          onClick={() => void onDecide(p.id, 'deny')}
        >
          拒绝
        </button>
      </div>
    </div>
  );
}

function PendingApprovalsCard({
  pending,
  inFlight,
  onDecide,
}: {
  pending: PendingApproval[];
  inFlight: Set<number>;
  onDecide: (id: number, decision: PendingDecision) => Promise<void>;
}) {
  return (
    <div class="card pending-box" id="pendingCard">
      <h2>
        <span>待审批连接</span>
        <span class="badge warn" id="pendingCount">{pending.length}</span>
      </h2>
      <div id="pendingList" style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
        {pending.map((p) => (
          <PendingApprovalRow key={p.id} item={p} busy={inFlight.has(p.id)} onDecide={onDecide} />
        ))}
      </div>
    </div>
  );
}

function PendingAnnotRequestRow({
  viewer: v,
  busy,
  onDecide,
}: {
  viewer: WebViewerInfo;
  busy: boolean;
  onDecide: (id: number, action: AnnotRequestAction) => Promise<void>;
}) {
  const screenLabel = v.screen_label || '默认屏幕';
  return (
    <div
      class="row"
      style={{
        justifyContent: 'space-between',
        padding: '8px 10px',
        background: 'var(--panel)',
        border: '1px solid var(--border)',
        borderRadius: '8px',
      }}
    >
      <div>
        <strong>#{v.id}</strong>{' · '}
        <span>{v.label || v.peer}</span>{' · '}
        <span class="badge info">{screenLabel}</span>
        <div style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '2px' }}>
          申请在 <strong>{screenLabel}</strong> 上进行涂鸦标注
        </div>
      </div>
      <div class="row">
        <button
          type="button"
          class="ok"
          disabled={busy}
          onClick={() => void onDecide(v.id, 'grant')}
        >
          允许
        </button>
        <button
          type="button"
          class="danger"
          disabled={busy}
          onClick={() => void onDecide(v.id, 'deny')}
        >
          拒绝
        </button>
      </div>
    </div>
  );
}

function PendingAnnotRequestsCard({
  requests,
  inFlight,
  onDecide,
}: {
  requests: WebViewerInfo[];
  inFlight: Set<number>;
  onDecide: (id: number, action: AnnotRequestAction) => Promise<void>;
}) {
  return (
    <div class="card pending-box" id="pendingAnnotCard">
      <h2>
        <span>待审批涂鸦申请</span>
        <span class="badge warn" id="pendingAnnotCount">{requests.length}</span>
      </h2>
      <div id="pendingAnnotList" style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
        {requests.map((v) => (
          <PendingAnnotRequestRow key={v.id} viewer={v} busy={inFlight.has(v.id)} onDecide={onDecide} />
        ))}
      </div>
    </div>
  );
}

function PendingPeerPairRow({
  item,
  busy,
  onDecide,
}: {
  item: PendingPeerPairRequest;
  busy: boolean;
  onDecide: (requestId: string, approve: boolean) => Promise<void>;
}) {
  return (
    <div
      class="row"
      style={{
        justifyContent: 'space-between',
        padding: '8px 10px',
        background: 'var(--panel)',
        border: '1px solid var(--border)',
        borderRadius: '8px',
      }}
    >
      <div>
        <strong>{item.requester_name || '未命名节点'}</strong>{' '}
        <span class="badge info">{item.requester_os || 'peer'}</span>{' '}
        <span class="badge ok" style={{ fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace' }}>
          核验码 {item.verify_code}
        </span>
        <div style={{ color: 'var(--muted)', fontSize: '12px', marginTop: '2px' }}>
          来源 <code>{item.remote_ip || '-'}</code>
          {item.requester_endpoints[0] && <> · <code>{item.requester_endpoints[0]}</code></>}
        </div>
      </div>
      <div class="row">
        <button
          type="button"
          class="ok"
          disabled={busy}
          onClick={() => void onDecide(item.request_id, true)}
        >
          允许配对
        </button>
        <button
          type="button"
          class="danger"
          disabled={busy}
          onClick={() => void onDecide(item.request_id, false)}
        >
          拒绝
        </button>
      </div>
    </div>
  );
}

function PendingPeerPairCard({
  requests,
  inFlight,
  onDecide,
}: {
  requests: PendingPeerPairRequest[];
  inFlight: Set<string>;
  onDecide: (requestId: string, approve: boolean) => Promise<void>;
}) {
  return (
    <div class="card pending-box" id="pendingPeerPairCard">
      <h2>
        <span>待审批集群配对</span>
        <span class="badge warn" id="pendingPeerPairCount">{requests.length}</span>
      </h2>
      <div id="pendingPeerPairList" style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
        {requests.map((item) => (
          <PendingPeerPairRow
            key={item.request_id}
            item={item}
            busy={inFlight.has(item.request_id)}
            onDecide={onDecide}
          />
        ))}
      </div>
    </div>
  );
}

export function BannersAndPending({ state, onRefresh, onOpenConfigCard }: BannersAndPendingProps) {
  const showToast = useToast();
  const [inFlight, setInFlight] = useState<Set<number>>(new Set());
  const [annotInFlight, setAnnotInFlight] = useState<Set<number>>(new Set());
  const [pairInFlight, setPairInFlight] = useState<Set<string>>(new Set());
  const { lastCapErr, isWin, needScreenRec, needAccessibility, showCapErr } = computeBannerFlags(state);

  const requestOsPermission = async (kind: string) => {
    const r = await apiPost<{ message?: string }>('/api/admin/permissions/request', { kind });
    if (r.ok) {
      showToast(r.data?.message || '已触发系统权限操作', 'ok');
    } else {
      showToast(r.data?.error || '操作失败', 'err');
    }
    await onRefresh();
  };

  const decidePending = async (id: number, decision: PendingDecision) => {
    if (inFlight.has(id)) return;
    setInFlight((prev) => new Set(prev).add(id));
    try {
      const r = await apiPost<{ ok?: boolean }>('/api/admin/pending/decide', { id, decision });
      if (!r.ok || r.data?.ok === false) {
        showToast(r.data?.error || '审批请求已过期或对方已断开', 'warn');
      } else {
        const toast = formatPendingDecisionToast(decision);
        showToast(toast.text, toast.kind);
      }
      await onRefresh();
    } finally {
      setInFlight((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  };

  const decideAnnotRequest = async (id: number, action: AnnotRequestAction) => {
    if (annotInFlight.has(id)) return;
    setAnnotInFlight((prev) => new Set(prev).add(id));
    try {
      const r = await apiPost<{ ok?: boolean }>('/api/admin/viewers/annotate', { id, action });
      if (!r.ok || r.data?.ok === false) {
        showToast(r.data?.error || '处理涂鸦申请失败', 'err');
      } else {
        showToast(
          action === 'grant' ? `已允许观众 #${id} 涂鸦` : `已拒绝观众 #${id} 的涂鸦申请`,
          action === 'grant' ? 'ok' : 'warn',
        );
      }
      await onRefresh();
    } finally {
      setAnnotInFlight((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
    }
  };

  const decidePeerPair = async (requestId: string, approve: boolean) => {
    if (pairInFlight.has(requestId)) return;
    setPairInFlight((prev) => new Set(prev).add(requestId));
    try {
      const r = await apiPost('/api/admin/cluster/pair/decide', { request_id: requestId, approve });
      if (!r.ok) {
        showToast(r.data?.error || '处理集群配对请求失败', 'err');
      } else {
        showToast(approve ? '已批准集群节点配对' : '已拒绝集群节点配对', approve ? 'ok' : 'warn');
      }
      await onRefresh();
    } finally {
      setPairInFlight((prev) => {
        const next = new Set(prev);
        next.delete(requestId);
        return next;
      });
    }
  };

  const pending = state.pending_approvals || [];
  const annotRequests = (state.web_viewers || []).filter((v) => v.annotation_requested && !v.can_annotate);
  const pairRequests = state.cluster?.pending_pair_requests || [];

  return (
    <>
      {state.host.config_corrupt && <ConfigCorruptBanner onOpenConfigCard={onOpenConfigCard} />}

      {needScreenRec && (
        <ScreenRecordingWarnBanner
          isWin={isWin}
          executablePath={state.host.executable_path || 'idis'}
          onRequestPermission={requestOsPermission}
        />
      )}

      {showCapErr && lastCapErr && (
        <CaptureErrorBanner lastCapErr={lastCapErr} onRequestPermission={requestOsPermission} />
      )}

      {needAccessibility && <AccessibilityWarnBanner onRequestPermission={requestOsPermission} />}

      {pending.length > 0 && (
        <PendingApprovalsCard pending={pending} inFlight={inFlight} onDecide={decidePending} />
      )}

      {annotRequests.length > 0 && (
        <PendingAnnotRequestsCard
          requests={annotRequests}
          inFlight={annotInFlight}
          onDecide={decideAnnotRequest}
        />
      )}

      {pairRequests.length > 0 && (
        <PendingPeerPairCard
          requests={pairRequests}
          inFlight={pairInFlight}
          onDecide={decidePeerPair}
        />
      )}
    </>
  );
}
