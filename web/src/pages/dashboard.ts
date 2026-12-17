import { state } from '../store/state';
import type { NavActions } from '../types/guard';
import { esc, fmtDateTime } from '../utils/dom';

export function renderDashboard(container: HTMLElement, nav: NavActions): void {
  const ov = state.overview;
  if (!ov) {
    container.innerHTML = '<div class="empty-state">正在加载全集群数据...</div>';
    return;
  }

  const nodes = ov.nodes || [];
  const byClient = ov.by_client || {};
  const clientEntries = Object.entries(byClient).sort((a, b) => b[1] - a[1]);
  const clientTotal = clientEntries.reduce((acc, [, v]) => acc + v, 0) || 1;
  const topRisk = state.callers.filter((c) => c.risk_score > 0 || c.decision).slice(0, 5);
  const alertHealth = (state.authHealth || []).filter(
    (h) => h.health_status === 'poisoned' || h.health_status === 'overloaded' || h.health_status === 'crowded',
  );

  container.innerHTML = `
    <div class="kpi-grid">
      <div class="kpi-card" id="kpiNodes">
        <div class="kpi-label"><span>在线 CPA 节点</span><span style="color:var(--text-3);">v${esc(ov.version)}</span></div>
        <div class="kpi-val">${ov.online_nodes} <span style="font-size:14px;color:var(--text-3);font-weight:500;">/ ${nodes.length}</span></div>
        <div class="kpi-sub">策略 v${ov.policy_revision} · 快照 rev-${ov.snapshot_revision} · ${esc(ov.store_driver)}</div>
      </div>
      <div class="kpi-card" id="kpiBlocked">
        <div class="kpi-label"><span>集群拦截 / 放行</span><span style="color:var(--primary);">日志 →</span></div>
        <div class="kpi-val" style="color:${ov.total_blocked > 0 ? 'var(--danger)' : 'var(--text)'};">${ov.total_blocked}</div>
        <div class="kpi-sub">总请求 ${ov.total_requests} · 仅记录 ${ov.total_audited} · 平滑回退 ${ov.total_fallbacks}</div>
      </div>
      <div class="kpi-card" id="kpiRisk">
        <div class="kpi-label"><span>高风险用户 / 隔离中</span><span style="color:var(--primary);">处置 →</span></div>
        <div class="kpi-val" style="color:${ov.high_risk_callers > 0 ? 'var(--warn)' : 'var(--text)'};">${ov.high_risk_callers} <span style="font-size:14px;color:var(--danger);font-weight:600;">(${ov.active_bans} 隔离)</span></div>
        <div class="kpi-sub">已归并 ${ov.mapped_users} 位 NewAPI 用户（${ov.mapped_tokens} 个密钥）</div>
      </div>
      <div class="kpi-card" id="kpiUpstreams">
        <div class="kpi-label"><span>上游 OAuth 投毒 / 异常</span><span style="color:var(--primary);">监控 →</span></div>
        <div class="kpi-val" style="color:${ov.upstream_poisons > 0 || alertHealth.length > 0 ? 'var(--danger)' : 'var(--ok)'};">${ov.upstream_poisons}</div>
        <div class="kpi-sub">累计上游错误 ${ov.upstream_errors} · 预警凭证 ${alertHealth.length} 张</div>
      </div>
    </div>

    <div class="card" id="dashNodesCard">
      <div class="card-head">
        <div>
          <h3 class="card-title">CPA 集群节点运行状态</h3>
          <p class="card-desc">每个 CPA 节点仅运行超薄内存探针，每 3 秒同步全集群快照并异步上报事件；任一节点离线超 60 秒自动推送飞书告警。</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center;">
          <span class="badge ${ov.online_nodes === nodes.length && nodes.length > 0 ? 'badge-ok' : 'badge-warn'}">${ov.online_nodes} / ${nodes.length} 在线</span>
          <button type="button" class="btn btn-sm" id="dashGoModePolicy">管理灰度模式 →</button>
        </div>
      </div>
      ${
        nodes.length === 0
          ? '<div class="empty-state">尚未收到 CPA 节点心跳。请在 CPA 的 config.yaml 中启用 client-guard v3 插件并指向控制面地址。</div>'
          : `<div class="table-wrap"><table>
              <thead>
                <tr>
                  <th>节点名称</th>
                  <th>状态</th>
                  <th>插件版本</th>
                  <th>生效模式</th>
                  <th>快照版本</th>
                  <th>OAuth 在途并发</th>
                  <th>请求 / 拦截</th>
                  <th>丢弃事件</th>
                  <th>最近心跳</th>
                </tr>
              </thead>
              <tbody>
                ${nodes
                  .map(
                    (n) => `<tr${state.focusNode && state.focusNode === n.node_id ? ' style="background:#eff6ff;"' : ''}>
                      <td><strong>${esc(n.node_id)}</strong></td>
                      <td><span class="badge ${n.online ? 'badge-ok' : 'badge-danger'}">${n.online ? '在线' : '离线'}</span></td>
                      <td class="mono">v${esc(n.agent_version)}</td>
                      <td><span class="badge ${n.global_mode === 'enforce' ? 'badge-danger' : n.global_mode === 'bypass' ? 'badge-neutral' : 'badge-warn'}">${n.global_mode === 'enforce' ? '拦截生效' : n.global_mode === 'bypass' ? '旁路' : '仅观察'}</span>${state.policy?.node_modes?.[n.node_id] ? ' <span class="badge badge-info">独立</span>' : ''}</td>
                      <td class="mono">rev-${n.snapshot_revision}${n.snapshot_revision < ov.snapshot_revision ? ' <span style="color:var(--warn);">(同步中)</span>' : ''}</td>
                      <td class="mono">${n.in_flight_oauth}</td>
                      <td class="mono">${n.total_requests} / ${n.total_blocked}</td>
                      <td class="mono" style="color:${n.dropped_events > 0 ? 'var(--warn)' : 'var(--text-3)'};">${n.dropped_events}</td>
                      <td class="mono">${esc(fmtDateTime(n.last_seen))}</td>
                    </tr>`,
                  )
                  .join('')}
              </tbody>
            </table></div>`
      }
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <div>
            <h3 class="card-title">高风险用户与预警凭证快览</h3>
            <p class="card-desc">实时汇聚全集群高风险调用方与过载/偏拥挤 OAuth 凭证</p>
          </div>
          <div style="display:flex;gap:6px;">
            <button type="button" class="btn btn-sm" id="dashGoUpstreams">凭证监控 →</button>
            <button type="button" class="btn btn-sm" id="dashGoRisk">风险处置 →</button>
          </div>
        </div>
        ${
          alertHealth.length === 0 && topRisk.length === 0
            ? '<div class="empty-state">当前全集群无高风险用户，也无过载/封禁 OAuth 凭证</div>'
            : `<div class="table-wrap"><table>
                <thead><tr><th>对象</th><th>类型 / 状态</th><th>节点</th><th>摘要</th></tr></thead>
                <tbody>
                  ${alertHealth
                    .slice(0, 4)
                    .map(
                      (h) => `<tr class="clickable" data-dash-up="${esc(h.node_id)}">
                        <td class="mono" style="font-size:12px;"><strong>${esc(h.auth_id.replace(/^claude-[0-9a-f]{8}-/i, 'claude-…-'))}</strong></td>
                        <td><span class="badge ${h.health_status === 'crowded' ? 'badge-warn' : 'badge-danger'}">${h.health_status === 'poisoned' ? '已封禁/投毒' : h.health_status === 'overloaded' ? '过载预警' : '偏拥挤'}</span></td>
                        <td class="mono">${esc(h.node_id)}</td>
                        <td class="mono" style="font-size:12px;">${h.active_callers_24h}人 · 429:${h.rate_limit_429_24h} · 5xx:${h.error_5xx_24h}</td>
                      </tr>`,
                    )
                    .join('')}
                  ${topRisk
                    .map(
                      (c) => `<tr class="clickable" data-dash-risk="${esc(c.username || c.caller_display)}">
                        <td><strong>${esc(c.username || c.caller_display)}</strong></td>
                        <td><span class="badge ${c.risk_score >= 80 ? 'badge-danger' : c.risk_score >= 60 ? 'badge-warn' : 'badge-info'}">${c.risk_score} 分</span></td>
                        <td class="mono">${esc((c.active_nodes || []).join(', ') || '—')}</td>
                        <td>${(c.risk_tags || []).slice(0, 2).map((t) => `<span class="badge badge-neutral" style="margin-right:4px;">${esc(t)}</span>`).join('') || '—'}</td>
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
            <h3 class="card-title">客户端指纹分布</h3>
            <p class="card-desc">CPA 侧真实 Body + Header 交叉识别统计</p>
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
    row.onclick = () => nav.goPage('upstreams_monitor');
  });
  container.querySelectorAll<HTMLElement>('[data-dash-risk]').forEach((row) => {
    row.onclick = () => nav.goRiskForSearch(row.dataset.dashRisk || '');
  });
}
