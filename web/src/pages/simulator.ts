import { apiFetch, mgmtBase } from '../api/client';
import { toast } from '../components/toast';
import { store } from '../store/state';
import type { SimulateResponse } from '../types/guard';
import { $button, $el, $input, $select, $textarea, esc } from '../utils/dom';
import { ACTION_LABELS, RISK_LEVEL_LABELS, actionBadgeClass, fmtClient, fmtTag } from '../utils/format';

export function simulatorTemplate(): string {
  return `
<section id="page-simulator" class="page hidden">
  <div class="card">
    <div class="card-head">
      <div class="toolbar">
        <span class="muted" style="font-size:12px; font-weight:600;">场景模板：</span>
        <button type="button" class="btn btn-sm" data-preset="claude_ok">正常 Claude Code</button>
        <button type="button" class="btn btn-sm" data-preset="codex_to_claude">Codex 越权调 Claude</button>
        <button type="button" class="btn btn-sm" data-preset="spoofed_claude">伪造请求头</button>
        <button type="button" class="btn btn-sm" data-preset="codex_ok">正常 Codex</button>
      </div>
      <div class="toolbar">
        <label class="switch"><input id="simUseDraft" type="checkbox" checked /><span class="switch-track"></span><span>按未保存草稿测试</span></label>
        <button id="simRunBtn" type="button" class="btn btn-primary">运行模拟</button>
      </div>
    </div>
    <div class="card-body">
      <div class="grid-2" style="margin-bottom:0;">
        <div class="form-grid">
          <div class="field"><label>API Key</label><input id="simApiKey" type="text" class="mono" /></div>
          <div class="field"><label>模拟来源 IP</label><input id="simClientIP" type="text" class="mono" placeholder="如 203.0.113.10" /></div>
          <div class="field">
            <label>入口协议</label>
            <select id="simFormat">
              <option value="claude">Anthropic (claude)</option>
              <option value="openai-response">Responses (codex)</option>
              <option value="openai">OpenAI Chat</option>
              <option value="gemini">Gemini</option>
            </select>
          </div>
          <div class="field"><label>请求路径</label><input id="simPath" type="text" class="mono" /></div>
          <div class="field"><label>目标渠道</label><input id="simProvider" type="text" class="mono" /></div>
          <div class="field">
            <label>凭证类型</label>
            <select id="simAuthType">
              <option value="oauth">OAuth 账号</option>
              <option value="api_key">API Key</option>
            </select>
          </div>
          <div class="field full"><label>请求头 (JSON)</label><textarea id="simHeaders" rows="5"></textarea></div>
          <div class="field full"><label>请求体 (JSON)</label><textarea id="simBody" rows="6"></textarea></div>
        </div>

        <div>
          <div id="simResultArea" class="sim-steps">
            <div class="empty">选择上方场景模板或填写参数，点击「运行模拟」查看各层策略命中情况</div>
          </div>
          <details id="simRawWrap" class="hidden" style="margin-top:12px;">
            <summary class="muted" style="cursor:pointer; font-size:12px;">查看原始返回数据</summary>
            <pre id="simRawPre" class="code-box"></pre>
          </details>
        </div>
      </div>
    </div>
  </div>
</section>`;
}

export function applySimPreset(name: string): void {
  const uid = JSON.stringify({
    device_id: 'a'.repeat(64),
    account_uuid: '11111111-2222-3333-4444-555555555555',
    session_id: '66666666-7777-8888-9999-aaaaaaaaaaaa',
  });
  const firstKey = (store.currentConfig && store.currentConfig.api_key_rules[0] && store.currentConfig.api_key_rules[0].api_key) || 'sk-cc-demo-1001';

  if (name === 'claude_ok') {
    $input('simApiKey').value = firstKey;
    $input('simClientIP').value = '203.0.113.10';
    $select('simFormat').value = 'claude';
    $input('simPath').value = '/v1/messages';
    $input('simProvider').value = 'claude';
    $select('simAuthType').value = 'oauth';
    $textarea('simHeaders').value = JSON.stringify(
      {
        'User-Agent': 'claude-cli/2.1.196 (external, cli)',
        'X-App': 'cli',
        'Anthropic-Version': '2023-06-01',
        'Anthropic-Beta': 'claude-code-20250219,oauth-2025-04-20',
      },
      null,
      2,
    );
    $textarea('simBody').value = JSON.stringify(
      {
        model: 'claude-sonnet-4-6',
        metadata: { user_id: uid },
        system: [{ type: 'text', text: "You are Claude Code, Anthropic's official CLI for Claude." }],
        messages: [{ role: 'user', content: 'hi' }],
      },
      null,
      2,
    );
  } else if (name === 'codex_to_claude') {
    $input('simApiKey').value = firstKey;
    $input('simClientIP').value = '203.0.113.10';
    $select('simFormat').value = 'openai-response';
    $input('simPath').value = '/v1/responses';
    $input('simProvider').value = 'claude';
    $select('simAuthType').value = 'oauth';
    $textarea('simHeaders').value = JSON.stringify(
      {
        'User-Agent': 'codex_cli_rs/0.177.4 (macOS; arm64)',
        Originator: 'codex_exec',
        'Session-Id': '66666666-7777-8888-9999-aaaaaaaaaaaa',
      },
      null,
      2,
    );
    $textarea('simBody').value = JSON.stringify(
      {
        model: 'claude-sonnet-4-6',
        instructions: 'You are Codex, based on GPT-5.',
        input: [{ role: 'user', content: 'fix bug' }],
      },
      null,
      2,
    );
  } else if (name === 'spoofed_claude') {
    $input('simApiKey').value = firstKey;
    $input('simClientIP').value = '198.51.100.42';
    $select('simFormat').value = 'claude';
    $input('simPath').value = '/v1/messages';
    $input('simProvider').value = 'claude';
    $select('simAuthType').value = 'oauth';
    $textarea('simHeaders').value = JSON.stringify(
      {
        'User-Agent': 'claude-cli/2.1.196 (external, cli)',
        'X-App': 'cli',
        'Anthropic-Beta': 'claude-code-20250219',
        Via: '1.1 reseller',
      },
      null,
      2,
    );
    $textarea('simBody').value = JSON.stringify(
      {
        model: 'claude-sonnet-4-6',
        metadata: { user_id: uid },
        system: [{ type: 'text', text: 'You are Codex, based on GPT-5.' }],
        tools: [{ name: 'apply_patch' }],
        messages: [{ role: 'user', content: 'hi' }],
      },
      null,
      2,
    );
  } else if (name === 'codex_ok') {
    $input('simApiKey').value = 'sk-codex-demo';
    $input('simClientIP').value = '203.0.113.10';
    $select('simFormat').value = 'openai-response';
    $input('simPath').value = '/v1/responses';
    $input('simProvider').value = 'codex';
    $select('simAuthType').value = 'oauth';
    $textarea('simHeaders').value = JSON.stringify(
      {
        'User-Agent': 'codex_cli_rs/0.177.4 (macOS; arm64)',
        Originator: 'codex_exec',
      },
      null,
      2,
    );
    $textarea('simBody').value = JSON.stringify(
      {
        model: 'gpt-5.4',
        instructions: 'You are Codex.',
        input: [{ role: 'user', content: 'hello' }],
      },
      null,
      2,
    );
  }
}

function renderSimResult(res: SimulateResponse): void {
  const p = res.client_profile || {};
  const bef = res.before_auth || {};
  const aft = res.after_auth;
  const beh = res.behavior;
  const act = res.final_action || 'allow';

  $el('simResultArea').innerHTML =
    '<div class="sim-step" style="border-color:' +
    (res.terminated ? 'var(--danger-border)' : 'var(--ok-border)') +
    '; background:' +
    (res.terminated ? 'var(--danger-bg)' : 'var(--ok-bg)') +
    ';">' +
    '<div class="sim-step-head"><span>最终判定结果</span><span class="badge ' +
    actionBadgeClass(act) +
    '">' +
    esc(ACTION_LABELS[act] || act) +
    (res.terminated ? ' · HTTP ' + (res.status_code || 403) : ' · 放行') +
    '</span></div>' +
    '<div style="font-size:12px;">' +
    esc((aft && aft.reason) || bef.reason || '符合全部安全策略') +
    '</div>' +
    '</div>' +
    '<div class="sim-step">' +
    '<div class="sim-step-head"><span>① 客户端指纹识别</span><span class="badge b-primary">' +
    esc(fmtClient(p.client_type)) +
    '</span></div>' +
    '<dl class="sim-kv"><dt>可信度</dt><dd>' +
    esc(p.confidence || '-') +
    (p.claimed_client && p.claimed_client !== p.client_type
      ? ' <span class="badge b-danger">识破伪造 ' + esc(p.claimed_client) + '</span>'
      : '') +
    '</dd><dt>正向特征</dt><dd class="mono">' +
    esc((p.matched_signals || []).join(', ') || '-') +
    '</dd>' +
    (p.conflict_signals && p.conflict_signals.length
      ? '<dt>冲突特征</dt><dd class="mono" style="color:var(--danger);">' + esc(p.conflict_signals.join(', ')) + '</dd>'
      : '') +
    '</dl>' +
    '</div>' +
    '<div class="sim-step">' +
    '<div class="sim-step-head"><span>② 准入与行为风控</span><span class="badge ' +
    actionBadgeClass(bef.effective_action) +
    '">' +
    esc((bef.effective_action && ACTION_LABELS[bef.effective_action]) || bef.effective_action || '放行') +
    '</span></div>' +
    '<dl class="sim-kv"><dt>命中规则</dt><dd class="mono">' +
    esc(bef.matched_rule || '无违例') +
    '</dd>' +
    (beh && beh.evaluated
      ? '<dt>行为评分</dt><dd><b>' +
        (beh.risk_score || 0) +
        ' 分</b>（' +
        esc((beh.risk_level && RISK_LEVEL_LABELS[beh.risk_level]) || beh.risk_level || '-') +
        '）' +
        (beh.risk_tags && beh.risk_tags.length ? ' · ' + esc(beh.risk_tags.map(fmtTag).join('、')) : '') +
        '</dd>'
      : '') +
    '</dl>' +
    '</div>' +
    (aft
      ? '<div class="sim-step"><div class="sim-step-head"><span>③ 上游出口保护</span><span class="badge ' +
        actionBadgeClass(aft.effective_action) +
        '">' +
        esc((aft.effective_action && ACTION_LABELS[aft.effective_action]) || aft.effective_action || '-') +
        '</span></div><dl class="sim-kv"><dt>目标渠道</dt><dd class="mono">' +
        esc(aft.target_provider) +
        ' (' +
        esc(aft.target_auth_type) +
        ')</dd><dt>命中规则</dt><dd class="mono">' +
        esc(aft.matched_rule || '-') +
        '</dd></dl></div>'
      : '');

  $el('simRawPre').textContent = JSON.stringify(res, null, 2);
  $el('simRawWrap').classList.remove('hidden');
}

export function bindSimulator(): void {
  $button('simRunBtn').onclick = async () => {
    let hdrs: Record<string, string> = {};
    try {
      const raw = $textarea('simHeaders').value.trim();
      hdrs = raw ? (JSON.parse(raw) as Record<string, string>) : {};
    } catch {
      toast('请求头 JSON 格式错误', 'err');
      return;
    }
    const btn = $button('simRunBtn');
    btn.disabled = true;
    btn.textContent = '模拟中...';
    try {
      const payload: Record<string, unknown> = {
        api_key: $input('simApiKey').value.trim(),
        client_ip: $input('simClientIP').value.trim(),
        source_format: $select('simFormat').value,
        request_path: $input('simPath').value.trim(),
        headers: hdrs,
        body: $textarea('simBody').value,
        target_provider: $input('simProvider').value.trim(),
        target_auth_type: $select('simAuthType').value,
      };
      if ($input('simUseDraft').checked && store.currentConfig) {
        payload.draft_config = store.currentConfig;
      }
      const res = await apiFetch<SimulateResponse>(mgmtBase + '/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      renderSimResult(res);
      toast('模拟完成', 'ok');
    } catch (err) {
      toast('模拟失败：' + (err instanceof Error ? err.message : String(err)), 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '运行模拟';
    }
  };
}
