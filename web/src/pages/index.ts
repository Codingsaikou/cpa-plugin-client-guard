import { $el } from '../utils/dom';
import { accessTemplate, bindAccess, renderAccessPage } from './access';
import { alertsTemplate, bindAlerts, renderAlertsPage } from './alerts';
import { behaviorTemplate, bindBehavior, renderBehaviorModules } from './behavior';
import { bindDashboard, dashboardTemplate, renderDashboard, renderDashboardRiskPreview } from './dashboard';
import { bindGlobalPolicy, globalTemplate, renderGlobalPolicy } from './global';
import { bindKeyBindings, keysTemplate, renderKeyBindings } from './keys';
import { bindLogs, logsTemplate, renderLogs } from './logs';
import { bindRisk, renderRiskTable, riskTemplate } from './risk';
import { bindSettings, renderSettingsPage, settingsTemplate } from './settings';
import { bindSimulator, simulatorTemplate } from './simulator';
import { bindStorage, renderStoragePage, storageTemplate } from './storage';
import { bindUpstreams, renderUpstreamIncidents, renderUpstreams, upstreamsTemplate } from './upstreams';

export function mountPages(): void {
  $el('pagesRoot').innerHTML = [
    dashboardTemplate(),
    riskTemplate(),
    globalTemplate(),
    keysTemplate(),
    upstreamsTemplate(),
    behaviorTemplate(),
    logsTemplate(),
    simulatorTemplate(),
    storageTemplate(),
    alertsTemplate(),
    accessTemplate(),
    settingsTemplate(),
  ].join('');

  bindDashboard();
  bindRisk();
  bindGlobalPolicy();
  bindKeyBindings();
  bindUpstreams();
  bindBehavior();
  bindLogs();
  bindSimulator();
  bindStorage();
  bindAlerts();
  bindAccess();
  bindSettings();
}

export function renderAllPageContents(): void {
  renderDashboard();
  renderRiskTable();
  renderGlobalPolicy();
  renderKeyBindings();
  renderUpstreams();
  renderBehaviorModules();
  renderStoragePage();
  renderAlertsPage();
  renderAccessPage();
  renderSettingsPage();
}

export {
  renderAccessPage,
  renderAlertsPage,
  renderBehaviorModules,
  renderDashboard,
  renderDashboardRiskPreview,
  renderGlobalPolicy,
  renderKeyBindings,
  renderLogs,
  renderRiskTable,
  renderSettingsPage,
  renderStoragePage,
  renderUpstreamIncidents,
  renderUpstreams,
};
