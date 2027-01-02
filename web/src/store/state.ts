import { deepClone } from '../utils/dom';
import type {
  AuditEventPage,
  AuthDailyUsageRow,
  CallerProfileView,
  OAuthAuthHealthView,
  OverviewPayload,
  PageId,
  PolicyConfig,
  UpstreamIncident,
} from '../types/guard';

export interface AppState {
  currentPage: PageId;
  focusNode: string;
  embedMode: boolean;
  overview: OverviewPayload | null;
  policy: PolicyConfig | null;
  policyDraft: PolicyConfig | null;
  policyRev: number;
  policyUpdatedBy: string;
  policyUpdatedAt: string;
  callers: CallerProfileView[];
  incidents: UpstreamIncident[];
  authHealth: OAuthAuthHealthView[];
  dailyUsageRows: AuthDailyUsageRow[];
  dailyUsageTodayCST: string;
  eventsPage: AuditEventPage;
  riskFilterLevel: string;
  riskFilterSearch: string;
  healthFilterStatus: string;
  healthFilterSearch: string;
  incidentFilterCat: string;
  incidentFilterSearch: string;
  logFilterNode: string;
  logFilterAction: string;
  logFilterQuery: string;
  logOffset: number;
  logLimit: number;
  logsLoading: boolean;
  riskLoading: boolean;
  dirty: boolean;
}

export const state: AppState = {
  currentPage: 'dashboard',
  focusNode: '',
  embedMode: false,
  overview: null,
  policy: null,
  policyDraft: null,
  policyRev: 0,
  policyUpdatedBy: '',
  policyUpdatedAt: '',
  callers: [],
  incidents: [],
  authHealth: [],
  dailyUsageRows: [],
  dailyUsageTodayCST: '',
  eventsPage: { events: [], total: 0, limit: 50, offset: 0 },
  riskFilterLevel: '',
  riskFilterSearch: '',
  healthFilterStatus: '',
  healthFilterSearch: '',
  incidentFilterCat: '',
  incidentFilterSearch: '',
  logFilterNode: '',
  logFilterAction: '',
  logFilterQuery: '',
  logOffset: 0,
  logLimit: 50,
  logsLoading: false,
  riskLoading: false,
  dirty: false,
};

let onDirtyChangeCb: (() => void) | null = null;

export function registerDirtyListener(cb: () => void): void {
  onDirtyChangeCb = cb;
}

export function setPolicyLoaded(pol: PolicyConfig, rev: number, updatedBy: string, updatedAt: string): void {
  state.policy = deepClone(pol);
  if (!state.dirty) {
    state.policyDraft = deepClone(pol);
  }
  state.policyRev = rev;
  state.policyUpdatedBy = updatedBy;
  state.policyUpdatedAt = updatedAt;
}

export function markDirty(): void {
  state.dirty = true;
  if (onDirtyChangeCb) onDirtyChangeCb();
}

export function discardDraft(): void {
  if (state.policy) {
    state.policyDraft = deepClone(state.policy);
  }
  state.dirty = false;
  if (onDirtyChangeCb) onDirtyChangeCb();
}

export function clearDirty(): void {
  state.dirty = false;
  if (onDirtyChangeCb) onDirtyChangeCb();
}
