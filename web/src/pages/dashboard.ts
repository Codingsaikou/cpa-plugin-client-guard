import { state } from '../store/state';
import { esc } from '../utils/dom';
import type { PageId } from '../types/guard';

function fmtTime(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', { hour12: false });
}

export function renderDashboard(container: HTMLElement, onNavigate: (p: PageId) => void): void {
  const ov = state.overview;
  if (!ov) {
    container.innerHTML = '<div class="empty-state">正在加载全集群数据...</div>';
    return;
  }

  const nodes = ov.nodes || [];
  const byClient = ov.by_client || {};
  const clientEntries = Object.entries(byClient).sort((a, b) => b[1] - a[1]);
  const clientTotal = clientEntries.reduce((acc, [, v]) => acc + v, 0) || 1;
  const topRisk = state.callers.filter((c) => c.risk_score > 0 || c.decision).slice(0, 6);

  container.innerHTML = `
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">在线 CPA 节点</div>
        <div class="kpi-val">${ov.online_nodes} <span style="font-size:14px;color:var(--text-3);font-weight:500;">/ ${nodes.length}</span></div>
        <div class="kpi-sub">快照版本 rev-${ov.snapshot_revision} · 存储 ${esc(ov.store_driver)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">集群拦截 / 放行</div>
        <div class="kpi-val" style="color:${ov.total_blocked > 0 ? 'var(--danger)' : 'var(--text-1)'};">${ov.total_blocked}</div>
        <div class="kpi-sub">总请求 ${ov.total_requests} · 仅记录 ${ov.total_audited} · 平滑回退 ${ov.total_fallbacks}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">高风险用户 / 隔离中</div>
        <div class="kpi-val" style="color:${ov.high_risk_callers > 0 ? 'var(--warn)' : 'var(--text-1)'};">${ov.high_risk_callers} <span style="font-size:14px;color:var(--danger);font-weight:600;">(${ov.active_bans} 隔离)</span></div>
        <div class="kpi-sub">已归并 ${ov.mapped_users} 位 NewAPI 用户（${ov.mapped_tokens} 个密钥）</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">上游 OAuth 投毒 / 异常</div>
        <div class="kpi-val" style="color:${ov.upstream_poisons > 0 ? 'var(--danger)' : 'var(--ok)'};">${ov.upstream_poisons}</div>
        <div class="kpi-sub">累计上游错误 ${ov.upstream_errors} · 活跃降级 ${ov.active_degrades}</div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">CPA 集群节点运行状态</h3>
          <p class="card-desc">每个 CPA 节点仅运行超薄内存探针，每 3 秒同步全集群快照并异步上报事件</p>
        </div>
        <span class="badge ${ov.online_nodes > 0 ? 'badge-ok' : 'badge-warn'}">${ov.online_nodes} 节点在线</span>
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
                      <td><span class="badge ${n.global_mode === 'enforce' ? 'badge-danger' : n.global_mode === 'bypass' ? 'badge-neutral' : 'badge-warn'}">${n.global_mode === 'enforce' ? '拦截生效' : n.global_mode === 'bypass' ? '旁路' : '仅观察'}</span>${state.policy?.node_modes?.[n.node_id] ? ' <span class="badge badge-info" title="该节点启用了独立模式覆盖">独立</span>' : ''}</td>
                      <td class="mono">rev-${n.snapshot_revision}${n.snapshot_revision < ov.snapshot_revision ? ' <span style="color:var(--warn);">(同步中)</span>' : ''}</td>
                      <td class="mono">${n.in_flight_oauth}</td>
                      <td class="mono">${n.total_requests} / ${n.total_blocked}</td>
                      <td class="mono" style="color:${n.dropped_events > 0 ? 'var(--warn)' : 'var(--text-3)'};">${n.dropped_events}</td>
                      <td class="mono">${esc(fmtTime(n.last_seen))}</td>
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
            <h3 class="card-title">高风险用户快览</h3>
            <p class="card-desc">跨全部 CPA 节点按用户维度聚合评分</p>
          </div>
          <button type="button" class="btn btn-sm" id="dashGoRisk">前往处置 →</button>
        </div>
        ${
          topRisk.length === 0
            ? '<div class="empty-state">当前无高风险异常用户</div>'
            : `<div class="table-wrap"><table>
                <thead><tr><th>用户</th><th>分数</th><th>活跃节点</th><th>命中特征</th></tr></thead>
                <tbody>
                  ${topRisk
                    .map(
                      (c) => `<tr>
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
            : `<div style="display:flex;flex-direction:column;gap:12px;">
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
              </div>`
        }
      </div>
    </div>
  `;

  const goRisk = container.querySelector('#dashGoRisk') as HTMLButtonElement | null;
  if (goRisk) goRisk.onclick = () => onNavigate('risk');
  const goLogs = container.querySelector('#dashGoLogs') as HTMLButtonElement | null;
  if (goLogs) goLogs.onclick = () => onNavigate('rules_logs');
}
