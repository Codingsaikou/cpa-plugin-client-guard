import { apiRequest } from '../api/client';
import { toast } from '../components/toast';
import { markDirty, state } from '../store/state';
import { copyToClipboard, esc } from '../utils/dom';

export function renderSettings(
  container: HTMLElement,
  onRerender: () => void,
  onSave: () => Promise<void>,
  onDiscard: () => void,
): void {
  const ov = state.overview;
  const pol = state.policyDraft;
  if (!ov || !pol) {
    container.innerHTML = '<div class="empty-state">加载系统状态中...</div>';
    return;
  }

  const metricsURL = 'http://127.0.0.1:9180/metrics';

  container.innerHTML = `
    <div class="policy-action-bar ${state.dirty ? 'dirty' : ''}">
      <div>
        <strong style="font-size:13.5px;color:var(--text);">${state.dirty ? '有未保存的设置改动（尚未生效）' : `系统配置已生效（策略 v${state.policyRev}）`}</strong>
        <div style="font-size:12px;color:var(--text-2);margin-top:2px;">修改日志保留天数或飞书 Webhook 告警配置后，点击右侧按钮保存生效。</div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        ${state.dirty ? '<button type="button" class="btn btn-sm" id="topDiscardBtn">放弃改动</button>' : ''}
        <button type="button" class="btn btn-sm ${state.dirty ? 'btn-primary' : ''}" id="topSaveBtn" ${state.dirty ? '' : 'disabled'}>${state.dirty ? '保存并生效' : '当前已生效'}</button>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">控制面与持久化状态</h3>
            <p class="card-desc">独立运行于 guard-control-plane，不占用 CPA 请求主链路</p>
          </div>
          <span class="badge badge-ok">v${esc(ov.version)}</span>
        </div>
        <div class="kv-grid">
          <div class="kv-item"><span>存储后端</span><strong class="mono">${esc(ov.store_driver)}</strong></div>
          <div class="kv-item"><span>当前生效策略版本</span><strong class="mono">v${ov.policy_revision}</strong></div>
          <div class="kv-item"><span>在线 CPA 节点</span><strong>${ov.online_nodes} / ${(ov.nodes || []).length}</strong></div>
          <div class="kv-item"><span>管理员登录鉴权</span><strong>${ov.trust_proxy_auth ? '复用 NewAPI 登录态' : '访问令牌模式'}</strong></div>
        </div>
        <div class="field" style="margin-top:14px;">
          <label>审计日志与异常记录保留天数</label>
          <input id="setRetention" type="number" min="1" max="365" value="${pol.retention_days || 30}" style="max-width:180px;" />
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">NewAPI 协同与身份归并</h3>
            <p class="card-desc">只读同步 app.tokens / app.users 哈希映射，不存储任何明文 API Key</p>
          </div>
          <span class="badge ${ov.enricher_enabled ? 'badge-ok' : 'badge-warn'}">${ov.enricher_enabled ? '已连接' : '未启用'}</span>
        </div>
        <div class="kv-grid">
          <div class="kv-item"><span>已映射密钥数</span><strong class="mono">${ov.mapped_tokens}</strong></div>
          <div class="kv-item"><span>已归并用户数</span><strong class="mono">${ov.mapped_users}</strong></div>
          <div class="kv-item"><span>最近同步时间</span><strong class="mono">${ov.enricher_last_sync ? esc(new Date(ov.enricher_last_sync).toLocaleString('zh-CN', { hour12: false })) : '—'}</strong></div>
          <div class="kv-item"><span>源头人工封号通道</span><strong>${ov.newapi_configured ? '<span style="color:var(--ok);">已就绪（需人工确认）</span>' : '<span style="color:var(--text-3);">未配置令牌</span>'}</strong></div>
        </div>
        ${ov.enricher_error ? `<div style="margin-top:10px;padding:8px 10px;border-radius:8px;background:#fef2f2;color:#991b1b;font-size:12px;">最近同步错误：${esc(ov.enricher_error)}</div>` : ''}
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">飞书 / Webhook 告警通知</h3>
          <p class="card-desc">全集群风险升级、CPA 节点离线/恢复、或上游账号被封/内容安全/代理故障时自动推送飞书卡片（内置冷却去重）</p>
        </div>
        <label style="font-size:13px;"><input id="alEn" type="checkbox" ${pol.alerting.enabled ? 'checked' : ''} /> 启用告警</label>
      </div>
      <div class="form-row-3">
        <div class="field" style="grid-column:span 2;">
          <label>Webhook 地址（飞书机器人 / 通用 JSON Webhook）</label>
          <input id="alUrl" type="url" placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..." value="${esc(pol.alerting.webhook_url || '')}" />
        </div>
        <div class="field">
          <label>用户风险告警最低级别</label>
          <select id="alLevel">
            <option value="warn"${pol.alerting.min_level === 'warn' ? ' selected' : ''}>关注及以上</option>
            <option value="degrade"${pol.alerting.min_level === 'degrade' ? ' selected' : ''}>高风险/限制及以上（推荐）</option>
            <option value="block"${pol.alerting.min_level === 'block' ? ' selected' : ''}>仅极高风险与上游紧急异常</option>
          </select>
        </div>
      </div>
      <div style="display:flex;gap:12px;align-items:flex-end;margin-top:10px;flex-wrap:wrap;">
        <div class="field" style="margin:0;width:200px;">
          <label>同类告警冷却时间（秒）</label>
          <input id="alCool" type="number" min="30" value="${pol.alerting.cooldown_seconds || 300}" />
        </div>
        <button type="button" class="btn btn-sm" id="testAlertBtn">发送测试告警</button>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">Prometheus 监控指标接入</h3>
          <p class="card-desc">仅限内网 Prometheus 抓取（外网 /guard/metrics 已按安全边界强制返回 404）</p>
        </div>
        <span class="badge badge-ok">仅内网开放</span>
      </div>
      <div style="display:flex;gap:10px;align-items:center;">
        <input type="text" readonly class="mono" value="${esc(metricsURL)}" style="flex:1;" />
        <button type="button" class="btn btn-sm" id="copyMetricsBtn">复制内网地址</button>
      </div>
    </div>
  `;

  (container.querySelector('#topSaveBtn') as HTMLButtonElement).onclick = () => void onSave();
  const topDiscard = container.querySelector('#topDiscardBtn') as HTMLButtonElement | null;
  if (topDiscard) topDiscard.onclick = onDiscard;

  (container.querySelector('#setRetention') as HTMLInputElement).onchange = (e) => {
    pol.retention_days = Math.max(1, Number((e.target as HTMLInputElement).value) || 30);
    markDirty();
    onRerender();
  };
  (container.querySelector('#alEn') as HTMLInputElement).onchange = (e) => {
    pol.alerting.enabled = (e.target as HTMLInputElement).checked;
    markDirty();
    onRerender();
  };
  (container.querySelector('#alUrl') as HTMLInputElement).oninput = (e) => {
    pol.alerting.webhook_url = (e.target as HTMLInputElement).value.trim();
    markDirty();
  };
  (container.querySelector('#alLevel') as HTMLSelectElement).onchange = (e) => {
    pol.alerting.min_level = (e.target as HTMLSelectElement).value;
    markDirty();
    onRerender();
  };
  (container.querySelector('#alCool') as HTMLInputElement).onchange = (e) => {
    pol.alerting.cooldown_seconds = Math.max(30, Number((e.target as HTMLInputElement).value) || 300);
    markDirty();
    onRerender();
  };

  (container.querySelector('#testAlertBtn') as HTMLButtonElement).onclick = async () => {
    const url = (container.querySelector('#alUrl') as HTMLInputElement).value.trim();
    if (!url) {
      toast('请先填写 Webhook 地址', 'warn');
      return;
    }
    try {
      await apiRequest('/api/v1/admin/alert/test', { method: 'POST', body: { webhook_url: url } });
      toast('测试告警发送成功，请检查飞书群消息', 'ok');
    } catch (err) {
      toast(err instanceof Error ? err.message : '测试发送失败', 'err');
    }
  };

  (container.querySelector('#copyMetricsBtn') as HTMLButtonElement).onclick = async () => {
    const ok = await copyToClipboard(metricsURL);
    toast(ok ? '已复制 Prometheus 指标地址' : '请手动复制输入框中的地址', ok ? 'ok' : 'warn');
  };
}
