import { renderClientChipsHTML } from '../components/clientChips';
import { openConfirm } from '../components/modal';
import { allClients, getHooks, setDirty, store } from '../store/state';
import { $el, $select } from '../utils/dom';

export function globalTemplate(): string {
  return `
<section id="page-global" class="page hidden">
  <div class="cascade-strip">
    <span class="muted">生效优先级：</span>
    <span class="cascade-node active"><span class="cascade-num">1</span>全局策略</span>
    <span class="cascade-arrow">→</span>
    <span class="cascade-node"><span class="cascade-num">2</span>分组 / 上游 / 行为风控</span>
    <span class="cascade-arrow">→</span>
    <span class="cascade-node"><span class="cascade-num">3</span>单密钥规则（最高优先）</span>
  </div>

  <div class="card">
    <div class="card-head">
      <h2 class="card-title">全局运行模式</h2>
    </div>
    <div class="card-body">
      <div class="mode-grid" id="globalModeGrid">
        <button type="button" class="mode-opt" data-gmode="audit">
          <div class="mode-opt-head"><span class="mode-opt-title">仅观察</span><span class="badge b-primary">安全试跑</span></div>
          <p class="mode-opt-desc">所有规则照常检测并写日志，不阻断任何请求</p>
        </button>
        <button type="button" class="mode-opt" data-gmode="enforce">
          <div class="mode-opt-head"><span class="mode-opt-title">拦截生效</span><span class="badge b-ok">生产推荐</span></div>
          <p class="mode-opt-desc">按各层规则实际执行拒绝、限流与封禁动作</p>
        </button>
        <button type="button" class="mode-opt" data-gmode="bypass">
          <div class="mode-opt-head"><span class="mode-opt-title">已暂停</span><span class="badge b-muted">全量放行</span></div>
          <p class="mode-opt-desc">临时跳过全部校验，紧急故障恢复时使用</p>
        </button>
      </div>
    </div>
  </div>

  <div class="grid-2">
    <div class="card">
      <div class="card-head">
        <h2 class="card-title">全局默认检测与密钥兜底</h2>
      </div>
      <div class="card-body">
        <div class="form-stack">
          <div class="field">
            <label>默认检测强度 <span class="tip" data-tip="宽松仅查客户端标识；标准核验请求头与协议；严格额外校验内容冲突防伪造">?</span></label>
            <select id="gDetectionLevel">
              <option value="loose">宽松</option>
              <option value="standard">标准</option>
              <option value="strict">严格</option>
            </select>
          </div>
          <div class="field">
            <label>未绑定密钥默认动作</label>
            <select id="gDefaultKeyAction">
              <option value="allow">放行</option>
              <option value="audit">仅记录</option>
              <option value="reject">拒绝</option>
            </select>
          </div>
          <div class="field">
            <label>未绑定密钥允许客户端</label>
            <div id="gDefaultKeyClients" class="chip-group"></div>
          </div>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2 class="card-title">未配置渠道默认上游策略</h2>
      </div>
      <div class="card-body">
        <div class="form-stack">
          <div class="field">
            <label>默认保护范围</label>
            <select id="gDefaultUpScope">
              <option value="oauth_only">仅保护 OAuth 账号</option>
              <option value="all">保护全部凭证</option>
              <option value="off">关闭上游校验</option>
            </select>
          </div>
          <div class="field">
            <label>默认违例动作</label>
            <select id="gDefaultUpAction">
              <option value="audit">仅记录</option>
              <option value="fallback">切换备用凭证</option>
              <option value="reject">直接拒绝</option>
              <option value="allow">放行</option>
            </select>
          </div>
          <div class="field">
            <label>默认允许客户端</label>
            <div id="gDefaultUpClients" class="chip-group"></div>
          </div>
        </div>
      </div>
    </div>
  </div>
</section>`;
}

export function renderGlobalPolicy(): void {
  const cfg = store.currentConfig;
  if (!cfg) return;
  const mode = cfg.global_mode || 'audit';
  document.querySelectorAll<HTMLButtonElement>('#globalModeGrid .mode-opt').forEach((btn) => {
    const m = btn.dataset.gmode;
    btn.className = 'mode-opt' + (m === mode ? ' selected-' + m : '');
  });
  const clients = allClients();
  $select('gDetectionLevel').value = cfg.detection_level || 'standard';
  $select('gDefaultKeyAction').value = cfg.defaults.key_policy.action || 'allow';
  $el('gDefaultKeyClients').innerHTML = renderClientChipsHTML(
    clients,
    cfg.defaults.key_policy.allowed_clients,
    'data-g-dk-client',
  );
  $select('gDefaultUpScope').value = cfg.defaults.upstream_policy.credential_scope || 'oauth_only';
  $select('gDefaultUpAction').value = cfg.defaults.upstream_policy.action || 'audit';
  $el('gDefaultUpClients').innerHTML = renderClientChipsHTML(
    clients,
    cfg.defaults.upstream_policy.allowed_clients,
    'data-g-up-client',
  );
}

export function bindGlobalPolicy(): void {
  $el('globalModeGrid').addEventListener('click', (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('.mode-opt');
    if (!btn || !store.currentConfig) return;
    const nextMode = btn.dataset.gmode;
    if (!nextMode || nextMode === store.currentConfig.global_mode) return;
    if (nextMode === 'audit') {
      store.currentConfig.global_mode = 'audit';
      setDirty(true);
      getHooks().renderAll();
      return;
    }
    openConfirm({
      title: nextMode === 'enforce' ? '开启全局拦截' : '暂停全部防护',
      message:
        nextMode === 'enforce'
          ? '开启后，所有命中拒绝或限流规则的请求将被真实阻断。'
          : '暂停后，插件将放行全部请求，不再执行任何客户端或行为风控。',
      okText: '确认切换',
      danger: nextMode === 'bypass',
      onConfirm: () => {
        if (!store.currentConfig) return;
        store.currentConfig.global_mode = nextMode;
        setDirty(true);
        getHooks().renderAll();
      },
    });
  });
}
