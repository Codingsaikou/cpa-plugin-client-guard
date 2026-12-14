import { apiFetch, mgmtBase } from '../api/client';
import { toast } from '../components/toast';
import { store } from '../store/state';
import { $button, $el, $input, $select } from '../utils/dom';

export function alertsTemplate(): string {
  return `
<section id="page-alerts" class="page hidden">
  <div class="card">
    <div class="card-head">
      <div class="toolbar">
        <h2 class="card-title">Webhook 通知渠道</h2>
        <span id="webhookTypeTag" class="badge b-muted hidden"></span>
      </div>
      <div class="toolbar">
        <label class="switch"><input id="sysAlertEnabled" type="checkbox" /><span class="switch-track"></span><span>启用通知</span></label>
        <button id="sysAlertTestBtn" type="button" class="btn btn-sm">发送测试通知</button>
      </div>
    </div>
    <div class="card-body">
      <div class="form-grid" style="max-width:780px;">
        <div class="field full">
          <label>Webhook 地址 <span class="tip" data-tip="填入飞书/Lark 群机器人地址时自动发送彩色卡片，其他地址发送标准 JSON">?</span></label>
          <input id="sysAlertUrl" type="text" class="mono" placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/..." />
        </div>
        <div class="field">
          <label>最低触发等级</label>
          <select id="sysAlertMinLevel">
            <option value="warn">关注及以上</option>
            <option value="degrade">降级及以上（推荐）</option>
            <option value="block">仅封禁阻断</option>
          </select>
        </div>
        <div class="field">
          <label>通知冷却（秒） <span class="tip" data-tip="同一用户在冷却时间内不重复推送，避免刷屏">?</span></label>
          <input id="sysAlertCooldown" type="number" min="10" max="86400" />
        </div>
      </div>
    </div>
  </div>
</section>`;
}

export function updateWebhookBadge(): void {
  const u = ($input('sysAlertUrl').value || '').trim().toLowerCase();
  const tag = $el('webhookTypeTag');
  if (!u) {
    tag.classList.add('hidden');
    return;
  }
  tag.classList.remove('hidden');
  if (u.includes('feishu.cn') || u.includes('larksuite.com')) {
    tag.className = 'badge b-primary';
    tag.textContent = '飞书 / Lark 卡片模式';
  } else {
    tag.className = 'badge b-muted';
    tag.textContent = '通用 JSON 推送';
  }
}

export function renderAlertsPage(): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const al = cfg.alerting;
  $input('sysAlertEnabled').checked = !!al.enabled;
  $input('sysAlertUrl').value = al.webhook_url || '';
  $select('sysAlertMinLevel').value = al.min_level || 'degrade';
  $input('sysAlertCooldown').value = String(al.cooldown_seconds || 300);
  updateWebhookBadge();
}

export function bindAlerts(): void {
  $input('sysAlertUrl').addEventListener('input', updateWebhookBadge);
  $button('sysAlertTestBtn').onclick = async () => {
    const u = $input('sysAlertUrl').value.trim();
    if (!u) {
      toast('请先填写 Webhook 地址', 'err');
      return;
    }
    const btn = $button('sysAlertTestBtn');
    btn.disabled = true;
    btn.textContent = '发送中...';
    try {
      await apiFetch(mgmtBase + '/alert/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ webhook_url: u }),
      });
      toast('测试通知已发送，请查收群聊消息', 'ok');
    } catch (err) {
      toast('发送失败：' + (err instanceof Error ? err.message : String(err)), 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '发送测试通知';
    }
  };
}
