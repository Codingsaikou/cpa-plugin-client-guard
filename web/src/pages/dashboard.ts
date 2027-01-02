import { state } from '../store/state';
import type { NavActions } from '../types/guard';
import { esc, fmtDateTime } from '../utils/dom';
import { healthStatusBadge, modeLabel, renderHealthSignalPills, riskTagLabel } from '../utils/labels';

export function renderDashboard(container: HTMLElement, nav: NavActions): void {
  const ov = state.overview;
  if (!ov) {
    container.innerHTML = '<div class="empty-state">正在加载全集群数据...</div>';
    return;
  }

  const pol = state.policy;
  const nodes = ov.nodes || [];
  const byClient = ov.by_client || {};
  const clientEntries = Object.entries(byClient).sort((a, b) => b[1] - a[1]);
  const clientTotal = clientEntries.reduce((acc, [, v]) => acc + v, 0) || 1;
  const topRisk = state.callers
    .filter((c) => (c.risk_tags && c.risk_tags.length > 0) || Boolean(c.decision?.active))
    .slice(0, 5);
  const alertHealth = (state.authHealth || []).filter(
    (h) => h.health_status === 'poisoned' || h.health_status === 'overloaded' || h.health_status === 'crowded',
  );
  const severeHealthCount = alertHealth.filter(
    (h) => h.health_status === 'poisoned' || h.health_status === 'overloaded',
  ).length;

  const enabledModelRules = (pol?.model_rate_limits || []).filter((r) => r.enabled).length;
  const oauthCap = pol?.oauth_auth_max_concurrency ?? 0;
  const qg = pol?.oauth_quota_guard;
  const quotaSummary = qg?.enabled
    ? `5h ${qg.warn_5h_percent}%/${qg.protect_5h_percent}% · ${qg.block_single_on_protect ? '单号429保号' : '单号仅报警'}`
    : '未开启';
  const cfAutoBanOn = Boolean(pol?.upstream_monitor?.content_filter_auto_ban_enabled);
  const alertOn = Boolean(pol?.alerting?.enabled && pol?.alerting?.webhook_url);
  const overrideCnt = Object.keys(pol?.node_modes || {}).length;
  const unbound = ov.unbound_channels || [];
  const unboundPreview = unbound
    .slice(0, 4)
    .map((u) => `#${u.channel_id} ${u.channel_name} → ${u.suggest_node}`)
    .join('、');

  const userStatusPill = (c: (typeof topRisk)[number]): string => {
    if (c.decision?.active && c.decision.action === 'block') {
      if (c.decision.newapi_banned) return '<span class="badge badge-danger">NewAPI 已封号</span>';
      return c.decision.expires_at
        ? '<span class="badge badge-danger">CPA 临时隔离中</span>'
        : '<span class="badge badge-danger">CPA 已封禁</span>';
    }
    if (c.decision?.active && c.decision.action === 'degrade') {
      return '<span class="badge badge-warn">已禁 OAuth</span>';
    }
    return '<span class="badge badge-warn">异常提醒</span>';
  };

  container.innerHTML = `
    <div class="section-hint-bar">
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
        <span class="badge ${ov.global_mode === 'enforce' ? 'badge-ok' : ov.global_mode === 'bypass' ? 'badge-neutral' : 'badge-warn'}">当前模式：${modeLabel(ov.global_mode)}</span>
        <span>已启用 <strong>${enabledModelRules}</strong> 条模型限流</span>
        <span>·</span>
        <span>单号并发上限 <strong>${oauthCap > 0 ? oauthCap : '不限'}</strong></span>
        <span>·</span>
        <span>水位监控 <strong style="color:${qg?.enabled ? 'var(--ok)' : 'var(--text-3)'};">${esc(quotaSummary)}</strong></span>
        <span>·</span>
        <span>红线拒答自动封禁 <strong style="color:${cfAutoBanOn ? 'var(--ok)' : 'var(--text-3)'};">${cfAutoBanOn ? '已开启' : '未开启'}</strong></span>
        ${overrideCnt > 0 ? `<span>·</span><span><strong>${overrideCnt}</strong> 台节点单独设了模式</span>` : ''}
        <span>·</span>
        <span>飞书告警 <strong style="color:${alertOn ? 'var(--ok)' : 'var(--text-3)'};">${alertOn ? '已开启' : '未开启'}</strong></span>
      </div>
      <div style="display:flex;gap:6px;">
        <button type="button" class="btn btn-sm" id="summaryGoQuota">凭证保护 →</button>
        <button type="button" class="btn btn-sm btn-ghost" id="summaryGoPolicy">流量限流</button>
        <button type="button" class="btn btn-sm btn-ghost" id="summaryGoSettings">告警设置</button>
      </div>
    </div>

    ${
      unbound.length > 0
        ? `<div class="section-hint-bar" style="background:#fffbeb;border-color:#fde68a;margin-top:-6px;">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;color:#92400e;">
              <span class="badge badge-warn">渠道同步提醒</span>
              <span>检测到 <strong>${unbound.length}</strong> 条 New API 在用渠道尚未加入自动启停联动：<strong>${esc(unboundPreview)}</strong>${unbound.length > 4 ? ` 等 ${unbound.length} 条` : ''}</span>
            </div>
            <button type="button" class="btn btn-sm btn-primary" id="dashGoSyncUnbound">去同步纳管 →</button>
          </div>`
        : ''
    }

    <div class="kpi-grid">
      <div class="kpi-card" id="kpiNodes">
        <div class="kpi-label"><span>在线 CPA 节点</span><span style="color:var(--text-3);">v${esc(ov.version)}</span></div>
        <div class="kpi-val">${ov.online_nodes} <span style="font-size:14px;color:var(--text-3);font-weight:500;">/ ${nodes.length}</span></div>
        <div class="kpi-sub">生效策略 v${ov.policy_revision} · 存储 ${esc(ov.store_driver)}</div>
      </div>
      <div class="kpi-card" id="kpiBlocked">
        <div class="kpi-label"><span>已拦截 / 限流次数</span><span style="color:var(--primary);">查日志 →</span></div>
        <div class="kpi-val" style="color:${ov.total_blocked > 0 ? 'var(--danger)' : 'var(--text)'};">${ov.total_blocked}</div>
        <div class="kpi-sub">累计请求 ${ov.total_requests} · 仅观察记录 ${ov.total_audited} · 切备用号 ${ov.total_fallbacks}</div>
      </div>
      <div class="kpi-card" id="kpiRisk">
        <div class="kpi-label"><span>异常提醒 / 已封禁用户</span><span style="color:var(--primary);">去处置 →</span></div>
        <div class="kpi-val" style="color:${ov.high_risk_callers > 0 ? 'var(--warn)' : 'var(--text)'};">${ov.high_risk_callers} <span style="font-size:14px;color:var(--danger);font-weight:600;">(${ov.active_bans} 封禁)</span></div>
        <div class="kpi-sub">已识别 ${ov.mapped_users} 位 NewAPI 用户（${ov.mapped_tokens} 个密钥）</div>
      </div>
      <div class="kpi-card" id="kpiUpstreams">
        <div class="kpi-label"><span>上游账号告警 / 故障</span><span style="color:var(--primary);">去排查 →</span></div>
        <div class="kpi-val" style="color:${ov.upstream_poisons > 0 || severeHealthCount > 0 ? 'var(--danger)' : 'var(--ok)'};">${severeHealthCount > 0 ? severeHealthCount : ov.upstream_poisons}</div>
        <div class="kpi-sub">高危预警凭证 ${severeHealthCount} 张 · 累计上游报错 ${ov.upstream_errors} 次</div>
      </div>
    </div>

    <div class="card" id="dashNodesCard">
      <div class="card-head">
        <div>
          <h3 class="card-title">CPA 集群节点运行状态</h3>
          <p class="card-desc">每个 CPA 节点自动每 3 秒同步最新策略；任一节点断连超过 60 秒会自动发飞书离线告警。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <span class="badge ${ov.online_nodes === nodes.length && nodes.length > 0 ? 'badge-ok' : 'badge-warn'}">${ov.online_nodes} / ${nodes.length} 在线</span>
          <button type="button" class="btn btn-sm" id="dashGoModePolicy">管理节点模式 →</button>
        </div>
      </div>
      ${
        nodes.length === 0
          ? '<div class="empty-state">尚未收到 CPA 节点心跳。请在 CPA 的 config.yaml 中启用 client-guard 插件并指向控制面地址。</div>'
          : `<div class="table-wrap"><table>
              <thead>
                <tr>
                  <th>节点名称</th>
                  <th>在线状态</th>
                  <th>插件版本</th>
                  <th>生效模式</th>
                  <th>策略同步</th>
                  <th>实时并发</th>
                  <th>请求 / 拦截</th>
                  <th>日志上报</th>
                  <th>最近心跳</th>
                </tr>
              </thead>
              <tbody>
                ${nodes
                  .map((n) => {
                    const synced = n.snapshot_revision >= ov.snapshot_revision;
                    return `<tr${state.focusNode && state.focusNode === n.node_id ? ' style="background:#eff6ff;"' : ''}>
                      <td class="mono" style="white-space:nowrap;"><strong>${esc(n.node_id)}</strong></td>
                      <td><span class="badge ${n.online ? 'badge-ok' : 'badge-danger'}">${n.online ? '在线' : '离线'}</span></td>
                      <td class="mono">v${esc(n.agent_version)}</td>
                      <td><span class="badge ${n.global_mode === 'enforce' ? 'badge-danger' : n.global_mode === 'bypass' ? 'badge-neutral' : 'badge-warn'}">${modeLabel(n.global_mode)}</span>${state.policy?.node_modes?.[n.node_id] ? ' <span class="badge badge-info">独立设置</span>' : ''}</td>
                      <td title="内部快照号 rev-${n.snapshot_revision}">${synced ? '<span class="badge badge-ok">已同步</span>' : '<span class="badge badge-warn">同步中</span>'}</td>
                      <td class="mono">${n.in_flight_oauth}</td>
                      <td class="mono">${n.total_requests} / ${n.total_blocked}</td>
                      <td>${n.dropped_events > 0 ? `<span class="badge badge-warn">丢包 ${n.dropped_events}</span>` : '<span style="color:var(--text-3);font-size:12px;">正常</span>'}</td>
                      <td class="mono">${esc(fmtDateTime(n.last_seen))}</td>
                    </tr>`;
                  })
                  .join('')}
              </tbody>
            </table></div>`
      }
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">需重点关注的账号与用户</h3>
            <p class="card-desc">点击任意一行直接跳转到对应页面定位详情</p>
          </div>
          <div style="display:flex;gap:6px;">
            <button type="button" class="btn btn-sm" id="dashGoUpstreams">凭证监控 →</button>
            <button type="button" class="btn btn-sm" id="dashGoRisk">用户监控 →</button>
          </div>
        </div>
        ${
          alertHealth.length === 0 && topRisk.length === 0
            ? '<div class="empty-state">目前全集群运行平稳，无异常提醒或封禁用户，也无异常/过载 OAuth 账号</div>'
            : `<div class="table-wrap"><table>
                <thead><tr><th>对象</th><th>状态</th><th>节点</th><th>异常摘要</th></tr></thead>
                <tbody>
                  ${alertHealth
                    .slice(0, 4)
                    .map(
                      (h) => `<tr class="clickable" data-dash-up="${esc(h.node_id)}">
                        <td class="mono" style="font-size:12px;"><strong>${esc(h.auth_id.replace(/^claude-[0-9a-f]{8}-/i, 'claude-…-').replace(/^codex-[0-9a-f]{8}-/i, 'codex-…-'))}</strong></td>
                        <td>${healthStatusBadge(h.health_status)}</td>
                        <td class="mono" style="white-space:nowrap;">${esc(h.node_id)}</td>
                        <td>${renderHealthSignalPills(h)}</td>
                      </tr>`,
                    )
                    .join('')}
                  ${topRisk
                    .map(
                      (c) => `<tr class="clickable" data-dash-risk="${esc(c.username || c.caller_display)}">
                        <td><strong>${esc(c.username || c.caller_display)}</strong></td>
                        <td>${userStatusPill(c)}</td>
                        <td class="mono">${esc((c.active_nodes || []).join(', ') || '—')}</td>
                        <td>${(c.risk_tags || []).slice(0, 2).map((t) => `<span class="badge ${t === 'content_safety_violation' ? 'badge-danger' : 'badge-warn'}" style="margin-right:4px;">${esc(riskTagLabel(t))}</span>`).join('') || (c.decision?.reason ? `<span style="font-size:12px;color:var(--text-2);">${esc(c.decision.reason.slice(0, 40))}</span>` : '—')}</td>
                      </tr>`,
                    )
                    .join('')}
                </tbody>
              </table></div>`
        }
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">客户端类型分布</h3>
            <p class="card-desc">基于请求头与请求体真实指纹识别统计</p>
          </div>
          <button type="button" class="btn btn-sm" id="dashGoLogs">查看日志 →</button>
        </div>
        ${
          clientEntries.length === 0
            ? '<div class="empty-state">暂无请求流量统计</div>'
            : `<div class="card-body"><div style="display:flex;flex-direction:column;gap:12px;">
                ${clientEntries
                  .map(([name, cnt]) => {
                    const pct = Math.round((cnt / clientTotal) * 100);
                    return `<div>
                      <div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px;">
                        <span><strong>${esc(name)}</strong></span>
                        <span class="mono">${cnt} (${pct}%)</span>
                      </div>
                      <div style="height:8px;border-radius:999px;background:#eef2f7;overflow:hidden;">
                        <div style="height:100%;width:${pct}%;background:#2563eb;border-radius:999px;"></div>
                      </div>
                    </div>`;
                  })
                  .join('')}
              </div></div>`
        }
      </div>
    </div>
  `;

  (container.querySelector('#summaryGoQuota') as HTMLButtonElement).onclick = () => nav.goPage('policy_quota');
  const syncUnboundBtn = container.querySelector('#dashGoSyncUnbound') as HTMLButtonElement | null;
  if (syncUnboundBtn) syncUnboundBtn.onclick = () => nav.goPage('policy_quota');
  (container.querySelector('#summaryGoPolicy') as HTMLButtonElement).onclick = () => nav.goPage('policy_traffic');
  (container.querySelector('#summaryGoSettings') as HTMLButtonElement).onclick = () => nav.goPage('settings');

  (container.querySelector('#kpiNodes') as HTMLElement).onclick = () => {
    container.querySelector('#dashNodesCard')?.scrollIntoView({ behavior: 'smooth' });
  };
  (container.querySelector('#kpiBlocked') as HTMLElement).onclick = () => nav.goPage('logs');
  (container.querySelector('#kpiRisk') as HTMLElement).onclick = () => nav.goPage('risk');
  (container.querySelector('#kpiUpstreams') as HTMLElement).onclick = () => nav.goPage('upstreams_monitor');

  (container.querySelector('#dashGoModePolicy') as HTMLButtonElement).onclick = () => nav.goPage('policy_traffic');
  (container.querySelector('#dashGoUpstreams') as HTMLButtonElement).onclick = () => nav.goPage('upstreams_monitor');
  (container.querySelector('#dashGoRisk') as HTMLButtonElement).onclick = () => nav.goPage('risk');
  (container.querySelector('#dashGoLogs') as HTMLButtonElement).onclick = () => nav.goPage('logs');

  container.querySelectorAll<HTMLElement>('[data-dash-up]').forEach((row) => {
    row.onclick = () => nav.goUpstreamsForSearch(row.dataset.dashUp || '');
  });
  container.querySelectorAll<HTMLElement>('[data-dash-risk]').forEach((row) => {
    row.onclick = () => nav.goRiskForSearch(row.dataset.dashRisk || '');
  });
}
