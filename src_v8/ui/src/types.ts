export type MainTab = 'apps' | 'sources' | 'records';

export type ConnectionPhase =
  | 'NotConfigured'
  | 'Disconnected'
  | 'Checking'
  | 'AwaitingAuth'
  | 'Connecting'
  | 'Connected'
  | 'PartiallyAvailable'
  | 'LimitedCoverage'
  | 'Disconnecting'
  | 'RestorePending';

export type TakeoverMode = 'EnhancedService' | 'CompatibleProxy' | 'LocalInboundOnly';
export type ScopeMode = 'SelectedAppsOnly' | 'SubscriptionRules' | 'ProxyAllRemaining' | 'DirectAllRemaining';
export type SourceKind = 'SubscriptionUrl' | 'LocalYamlFile' | 'ShareLinks' | 'StaticChannel';
export type RoutePurpose = 'WorkFixed' | 'DailyBrowse' | 'DownloadDedicated' | 'Custom';
export type RegionConstraintMode = 'Any' | 'SameAsAnchor' | 'SpecificRegions';
export type CandidatePoolMode = 'ManualLock' | 'StrictPool' | 'PreferPool' | 'AllAllowed';
export type AutoSwitchMode = 'Locked' | 'FaultOnly' | 'FaultAndSustainedSlow';
export type FailureAction = 'PauseNewConnections' | 'NotifyOnly' | 'SwitchWithinBoundary';
export type FrontHopMode = 'Direct' | 'FollowPrimary' | 'PinnedNode';
export type BindingDuration = 'Permanent' | 'CurrentSessionOnly' | 'UntilEndOfToday';
export type MemberConfidence =
  | 'ConfirmedPrimary'
  | 'ConfirmedCompanion'
  | 'UserConfirmed'
  | 'PendingReview'
  | 'UserRejected'
  | 'SharedHostLimited';

export interface OperationResult<T = unknown> {
  ok: boolean;
  message: string;
  detail?: string;
  data?: T;
}

export interface StaticLandingSpec {
  protocol: string;
  server: string;
  port: number;
  username: string;
  hasPassword?: boolean;
  plainPasswordInput?: string | null;
  allowUdp: boolean;
  expectedExitIp: string;
  supplierLabel: string;
}

export interface SourceNodeRecord {
  nodeId: string;
  sourceId: string;
  displayName: string;
  runtimeProxyName: string;
  protocol: string;
  server: string;
  port: number;
  supportsUdp: boolean;
  inferredRegionCode: string;
  verifiedRegionCode: string;
  regionConflict: boolean;
  effectiveRegionCode: string;
  lastDelayMs: number;
  lastThroughputMBps: number;
  alive: boolean;
  lastExitIp: string;
  lastCheckedAtUtc?: string | null;
}

export interface SourceRecord {
  id: string;
  name: string;
  kind: SourceKind;
  sourceUrl: string;
  downloadMode: string;
  userAgent: string;
  autoUpdateHours: number;
  enabled: boolean;
  isBaseRuleSource: boolean;
  detectedFormat: string;
  nodeCount: number;
  groupCount: number;
  ruleCount: number;
  hasQuota: boolean;
  uploadBytes: number;
  downloadBytes: number;
  totalBytes: number;
  expireAtUtc?: string | null;
  createdAtUtc: string;
  lastUpdatedAtUtc: string;
  lastAttemptAtUtc?: string | null;
  lastError: string;
  revision: number;
  nodes: SourceNodeRecord[];
  parseWarnings: string[];
  staticLanding?: StaticLandingSpec | null;
}

export interface RouteSwitchRecord {
  id: string;
  routeId: string;
  routeName: string;
  atUtc: string;
  fromNodeId: string;
  fromNodeLabel: string;
  toNodeId: string;
  toNodeLabel: string;
  triggerType: string;
  reasonSummary: string;
  excludedCandidates: string[];
  impactNote: string;
  canUndo: boolean;
}

export interface RouteProfile {
  id: string;
  ownerAppId?: string;
  name: string;
  purpose: RoutePurpose;
  accentColor: string;
  enabled: boolean;
  allowedSourceIds: string[];
  allowCrossSourceFailover: boolean;
  regionMode: RegionConstraintMode;
  allowedRegions: string[];
  anchorRegionCode: string;
  poolMode: CandidatePoolMode;
  candidateNodeIds: string[];
  currentNodeId: string;
  manualLockNodeId: string;
  manualLockUntilUtc?: string | null;
  switchMode: AutoSwitchMode;
  onFailure: FailureAction;
  isFixedExit: boolean;
  fixedFrontHopSourceId: string;
  fixedFrontHopNodeId: string;
  frontHopMode: FrontHopMode;
  requireExpectedExitMatch: boolean;
  expectedExitIp: string;
  allowUdp: boolean;
  baselineMBps: number;
  cooldownMinutes: number;
  maxAutoSwitchesPer30Min: number;
  backoffMinutes: number;
  allowActiveThroughputProbe: boolean;
  dailyProbeBudgetMiB: number;
  usedProbeTodayMiB: number;
  lastVerifiedExitIp: string;
  lastVerifiedRegion: string;
  lastVerifiedOrg: string;
  lastDelayMs: number;
  lastVerifiedAtUtc?: string | null;
  lastAttemptAtUtc?: string | null;
  lastCheckError: string;
  runtimeHealthState: string;
  runtimeHealthReason: string;
  assignedProbePort: number;
  lastSwitch?: RouteSwitchRecord | null;
}

export interface AppMemberRecord {
  fullPath: string;
  exeName: string;
  publisher: string;
  productName: string;
  confidence: MemberConfidence;
  reason: string;
  firstSeenAtUtc: string;
  fileExists: boolean;
}

export interface AppBindingRecord {
  id: string;
  displayName: string;
  installId: string;
  primaryExePath: string;
  primaryExeName: string;
  installRoot: string;
  publisher: string;
  productName: string;
  appUserModelId?: string;
  packageFamilyName?: string;
  packageEntryId?: string;
  aliases?: string[];
  catalogSource: string;
  routeId: string;
  directOverride: boolean;
  protectFromGlobal?: boolean;
  followAppAutoConnect?: boolean;
  followAppAutoDisconnect?: boolean;
  members: AppMemberRecord[];
  pendingMembers: AppMemberRecord[];
  rejectedMemberPaths: string[];
  duration: BindingDuration;
  expiresAtUtc?: string | null;
  enabled: boolean;
  favorite: boolean;
  hidden: boolean;
  manualSortOrder: number;
  useCount: number;
  lastUsedAtUtc?: string | null;
  updatedAtUtc: string;
  iconDataUrl: string;
  iconNeedsLightBackdrop?: boolean;
  isRunning: boolean;
  runningInstanceCount: number;
  activeConnectionCount: number;
  observedStatusLabel: string;
  lastObservedRoute: string;
  lastObservedAtUtc?: string | null;
  hasSharedHostLimitation: boolean;
  coverageNote: string;
  hasMixedOldConnections?: boolean;
}

export interface SoftwareCatalogEntry {
  catalogKey: string;
  stableIdentityKey?: string;
  displayName: string;
  primaryExePath: string;
  primaryExeName: string;
  installRoot: string;
  publisher: string;
  productName: string;
  appUserModelId?: string;
  packageFamilyName?: string;
  aliases?: string[];
  sourceTag: string;
  iconDataUrl: string;
  iconNeedsLightBackdrop?: boolean;
  isRunning: boolean;
  isAlreadySelected: boolean;
  selectedBindingId?: string;
  hasDuplicateName: boolean;
  isSharedRuntime: boolean;
  discoveredCompanions?: AppMemberRecord[];
}

export interface WorkspaceProfile {
  id: string;
  name: string;
  description: string;
  scopeMode: ScopeMode;
  appToRouteMap: Record<string, string>;
  launchOrderAppIds: string[];
  requireRoutesReadyBeforeLaunch: boolean;
  closeOnlyLaunchedInstancesOnExit: boolean;
  updatedAtUtc: string;
}

export interface ActivityEventRecord {
  id: string;
  atUtc: string;
  level: string;
  category: string;
  title: string;
  detail: string;
  routeId?: string | null;
  appId?: string | null;
  undoSwitchId?: string | null;
}

export interface CustomRuleOverride {
  id: string;
  ruleExpression: string;
  note: string;
  enabled: boolean;
}

export interface EffectiveRuleItem {
  index: number;
  source: string;
  expression: string;
}

export interface LiveConnectionItem {
  id: string;
  host: string;
  destinationIp: string;
  destinationPort: string;
  network: string;
  type: string;
  process: string;
  processPath: string;
  rule: string;
  rulePayload: string;
  chains: string[];
  upload: number;
  download: number;
  start: string;
}

export interface KernelLogItem {
  time: string;
  level: string;
  source: string;
  message: string;
}

export interface ChannelTimeSeriesPoint {
  timestampMs: number;
  downBytesPerSecByChannel: Record<string, number>;
  upBytesPerSecByChannel: Record<string, number>;
  channelLabels: Record<string, string>;
}

export interface ServiceRuntimeDetail {
  installed: boolean;
  running: boolean;
  serviceStatusText: string;
  registeredBinaryPath: string;
  expectedManagedDir: string;
  isLegacyPortablePath: boolean;
  isRunningPortable: boolean;
  canUninstall: boolean;
  mihomoHashMismatch?: boolean;
  serviceBinaryOutdated?: boolean;
  outdatedSummary?: string;
}

export interface DuplicateBindingConflict {
  softwareDisplayName: string;
  stableIdentityKey: string;
  conflictingBindingIds: string[];
  optionLabels: string[];
}

export interface V7Preferences {
  preferredTakeover: TakeoverMode;
  scopeMode: ScopeMode;
  defaultRemainingRouteId: string;
  defaultRemainingSourceId?: string;
  baseRuleSourceId?: string;
  globalProxySourceId?: string;
  theme: 'light' | 'dark' | 'system';
  privacyMaskIp: boolean;
  closeToTray: boolean;
  launchAtStartup: boolean;
  autoConnectOnLaunch: boolean;
  openWindowOnStartup: boolean;
  showMiniMonitor: boolean;
  allowLan: boolean;
  ipv6: boolean;
  mixedPort: number;
  controllerPort: number;
  probePort: number;
  tunStack: string;
  tunStrictRoute: boolean;
  systemProxyBypass: string;
  delayTestUrl: string;
  delayTestTimeoutMs?: number;
  lanDirectExceptions: string[];
  customRules: CustomRuleOverride[];
  appSortMode: 'smart' | 'manual' | 'name';
  meteredNetworkPauseProbe: boolean;
  pauseNormalRoutesActive: boolean;
  pauseUntilUtc?: string | null;
  activeWorkspaceId: string;
  autoMonitorIntervalSeconds?: number;
  autoMonitorEnabled?: boolean;
  revision: number;
}

export interface RouteTrafficSample {
  routeId: string;
  routeName: string;
  upBytesPerSec: number;
  downBytesPerSec: number;
  activeConnections: number;
  delayMs: number;
}

export interface V7StatusSnapshot {
  generation: number;
  operationId: string;
  stateRevision: number;
  phase: ConnectionPhase;
  headline: string;
  subtitle: string;
  primaryActionLabel: string;
  activeTakeover: TakeoverMode;
  scopeMode: ScopeMode;
  coreRunning: boolean;
  corePid: number;
  coreVersion: string;
  mixedPort: number;
  serviceInstalled: boolean;
  serviceRunning: boolean;
  legacyTaskDetected: boolean;
  systemProxyActive: boolean;
  tunActive: boolean;
  hasPendingRestore: boolean;
  pauseNormalRoutesActive: boolean;
  pauseUntilUtc?: string | null;
  sourceCount: number;
  selectedAppCount: number;
  protectedAppCount: number;
  pausedAppCount: number;
  pendingMemberReviewCount: number;
  upSpeedBytes: number;
  downSpeedBytes: number;
  activeConnectionCount: number;
  coreError: string;
  warnings: string[];
  managedNotices: string[];
  routeSpeeds?: Record<string, RouteTrafficSample>;
  autoMonitorRunning?: boolean;
  autoMonitorCycles?: number;
  autoMonitorLastSampleAtUtc?: string | null;
  autoMonitorSummary?: string;
  appFollowWatchActive?: boolean;
  appFollowWatchSummary?: string;
  serviceDetail?: ServiceRuntimeDetail | null;
  duplicateConflicts?: DuplicateBindingConflict[];
  externalTunConflict?: string;
  externalProxyConflict?: string;
  externalProxyStale?: boolean;
}

export interface IpProbeResult {
  ok: boolean;
  error: string;
  exitIp: string;
  country: string;
  countryCode: string;
  region: string;
  city: string;
  asn: string;
  org: string;
  ipType: string;
  delayMs: number;
  dataSource: string;
}

export interface MigrationPreviewResult {
  foundLegacyData: boolean;
  legacyVersionLabel: string;
  sourceCount: number;
  fixedChannelCount: number;
  appRuleCount: number;
  notices: string[];
  unsupportedFields: string[];
}

export interface ToastItem {
  id: string;
  tone: 'success' | 'error' | 'warning' | 'info';
  title: string;
  detail?: string;
}

export interface AppDiagnosticCheckItem {
  title: string;
  status: 'ok' | 'warn' | 'error' | 'unknown';
  detail: string;
  actionKey: string;
  actionLabel: string;
}

export interface AppDiagnosticReport {
  appId: string;
  appName: string;
  checkedAtUtc: string;
  overallStatus: 'ok' | 'warn' | 'error' | 'unknown';
  summary: string;
  currentNodeName: string;
  currentNodeDelayMs: number;
  verifiedExitIp: string;
  verifiedExitRegion: string;
  activeProxyConnections: number;
  activeDirectConnections: number;
  activeRejectConnections: number;
  pendingMemberCount: number;
  checks: AppDiagnosticCheckItem[];
}
