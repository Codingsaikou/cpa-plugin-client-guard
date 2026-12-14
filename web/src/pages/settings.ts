import { apiFetchText, clearMgmtKey, getMgmtKey, mgmtBase, setMgmtKey } from '../api/client';
import { closeDrawer, openDrawer } from '../components/drawer';
import { openConfirm } from '../components/modal';
import { toast } from '../components/toast';
import { defaultConfigClient, getHooks, loadAll, setDirty, store } from '../store/state';
import { $, $button, $el, $input, $select, esc } from '../utils/dom';

export function settingsTemplate(): string {
  return `
<section id="page-settings" class="page hidden">
  <div class="grid-2">
    <div class="card">
      <div class="card-head"><h2 class="card-title">拦截响应与存储</h2></div>
      <div class="card-body">
        <div class="form-stack">
          <div class="field">
            <label>拒绝状态码</label>
            <select id="sysRejectStatus">
              <option value="403">403 禁止访问（推荐）</option>
              <option value="400">400 请求非法</option>
              <option value="429">429 请求受限</option>
            </select>
          </div>
          <div class="field">
            <label>报错信息详略</label>
            <select id="sysErrorDetail">
              <option value="detailed">详细原因（方便排查）</option>
              <option value="generic">通用提示（隐藏策略细节）</option>
            </select>
          </div>
          <div class="field">
            <label>内存日志条数上限</label>
            <input id="sysAuditBuffer" type="number" min="10" max="5000" />
          </div>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head"><h2 class="card-title">管理认证与重置</h2></div>
      <div class="card-body">
        <div class="form-stack">
          <div class="field">
            <label>当前会话</label>
            <div class="toolbar">
              <span class="badge b-ok">已通过管理密钥认证</span>
              <button id="changeKeyBtn" type="button" class="btn btn-sm">更换密钥</button>
              <button id="logoutBtn" type="button" class="btn btn-danger-ghost btn-sm">退出登录</button>
            </div>
          </div>
          <div class="field" style="padding-top:12px; border-top:1px solid var(--border);">
            <label>恢复出厂策略</label>
            <div class="toolbar">
              <button id="resetDefaultCfgBtn" type="button" class="btn btn-danger-ghost btn-sm">恢复默认配置</button>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>

  <div class="card">
    <div class="card-head">
      <h2 class="card-title">Prometheus 监控指标端点</h2>
      <div class="toolbar">
        <button id="sysCopyMetricsBtn" type="button" class="btn btn-sm">复制路径</button>
        <button id="sysPreviewMetricsBtn" type="button" class="btn btn-primary btn-sm">预览实时指标</button>
      </div>
    </div>
    <div class="card-body">
      <div class="form-stack">
        <div class="field">
          <label>抓取路径（需携带 <code>Authorization: Bearer &lt;management-key&gt;</code>）</label>
          <input id="sysMetricsURL" type="text" class="mono" readonly />
        </div>
        <div class="muted" style="font-size:12px;">暴露请求拦截计数、并发在途数、封禁数、上游 OAuth 投毒/异常分类计数、存储连接状态与集群策略版本号，可直接接入 Prometheus + Grafana + Alertmanager。</div>
      </div>
    </div>
  </div>
</section>`;
}

export function renderSettingsPage(): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  $select('sysRejectStatus').value = String(cfg.reject_status_code || 403);
  $select('sysErrorDetail').value = cfg.error_detail_mode || 'detailed';
  $input('sysAuditBuffer').value = String(cfg.audit_buffer_size || 500);
  const metricsInput = $('sysMetricsURL') as HTMLInputElement | null;
  if (metricsInput) {
    metricsInput.value = window.location.origin + mgmtBase + '/metrics';
  }
}

export function bindSettings(): void {
  $button('sysCopyMetricsBtn').onclick = async () => {
    const inp = $input('sysMetricsURL');
    try {
      await navigator.clipboard.writeText(inp.value);
      toast('已复制 Prometheus 抓取路径', 'ok');
    } catch {
      inp.select();
      document.execCommand('copy');
      toast('已复制 Prometheus 抓取路径', 'ok');
    }
  };

  $button('sysPreviewMetricsBtn').onclick = async () => {
    const btn = $button('sysPreviewMetricsBtn');
    btn.disabled = true;
    btn.textContent = '加载中...';
    try {
      const text = await apiFetchText(mgmtBase + '/metrics');
      openDrawer(
        'Prometheus 实时指标预览',
        '<pre class="code-box" style="max-height:72vh; margin-top:0;">' + esc(text) + '</pre>',
        '<button type="button" class="btn" id="drwCancel">关闭</button>',
      );
      $button('drwCancel').onclick = closeDrawer;
    } catch (err) {
      toast('获取指标失败：' + (err instanceof Error ? err.message : String(err)), 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '预览实时指标';
    }
  };

  $button('changeKeyBtn').onclick = () => {
    openConfirm({
      title: '更换管理密钥',
      html: '<div class="field" style="margin-top:8px;"><label>新管理密钥</label><input id="newMgmtKeyInput" type="password" placeholder="输入新的 secret-key" /></div>',
      okText: '验证并切换',
      onConfirm: async () => {
        const val = $input('newMgmtKeyInput').value.trim();
        if (!val) throw new Error('请输入新密钥');
        const prev = getMgmtKey();
        setMgmtKey(val, false);
        try {
          await loadAll(false);
          setMgmtKey(val, true);
          toast('管理密钥已切换', 'ok');
        } catch (err) {
          setMgmtKey(prev, false);
          throw new Error('密钥验证失败：' + (err instanceof Error ? err.message : String(err)));
        }
      },
    });
  };

  $button('resetDefaultCfgBtn').onclick = () => {
    openConfirm({
      title: '恢复默认配置',
      message: '将所有策略重置为出厂默认值（重置后点击底部「保存生效」才真正写入文件）。',
      okText: '确认恢复',
      danger: true,
      onConfirm: () => {
        store.currentConfig = defaultConfigClient();
        setDirty(true);
        getHooks().renderAll();
        toast('已加载默认配置，点击保存生效', 'warn');
      },
    });
  };

  $button('logoutBtn').onclick = () => {
    openConfirm({
      title: '退出控制台',
      message: '退出后将清除本机浏览器暂存的管理密钥。',
      okText: '确认退出',
      onConfirm: () => {
        if (store.autoRefreshTimer !== null) {
          window.clearInterval(store.autoRefreshTimer);
          store.autoRefreshTimer = null;
        }
        clearMgmtKey();
        store.currentConfig = null;
        setDirty(false);
        $el('app').classList.add('hidden');
        $el('authGate').classList.remove('hidden');
        $input('mgmtKeyInput').value = '';
      },
    });
  };
}
