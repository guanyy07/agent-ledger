export { stats, statsToMarkdown, statsToText } from "./stats.js";
export type { StatsReport, StatsOptions, ToolStats, ErrorGroup } from "./stats.js";
export { doctor, doctorToMarkdown, doctorToText } from "./doctor.js";
export type { DoctorReport, DoctorRunReport, DoctorIssue, DoctorSeverity, DoctorIndexReport, DoctorIndexStatus, DoctorViewsReport, DoctorOptions } from "./doctor.js";
export { LedgerStore, newRunId, eventHash, type StoreOptions, type ArchiveInfo, type ForkOptions, type RecoveryReport, type RecoveryAction, type RecoveryActionKind } from "./store.js";
export { replayMatrix, matrixToMarkdown } from "./matrix.js";
export type { MatrixVariant, MatrixRow, ReplayMatrix } from "./matrix.js";
export { captureGitSnapshot, compareGitSnapshot, verifyGitSnapshot, parseGitSnapshot, materializeGitSnapshot, captureFsSnapshot, compareFsSnapshot, verifyFsSnapshot, parseFsSnapshot } from "./snapshot.js";
export type { GitSnapshot, SnapshotCheck, MaterializeResult, FsSnapshot, FsSnapshotCheck, FsSnapshotOptions } from "./snapshot.js";
export { LedgerIndex, sqliteAvailable, IndexVerificationError, IndexStaleError } from "./sqlite-index.js";
export type { IndexStats, RunQuery, EventQuery, IndexedEvent, QueryResult } from "./sqlite-index.js";
export {
  parseQuerySpec, queryHash, specUsesDataMatcher,
  emptyViewStore, parseViewStore, loadViewStore, saveViewStore,
  getView, saveView, removeView, assertViewName, viewsPath,
  VIEW_STORE_FORMAT, VIEW_NAME_RE, QUERY_LIMIT_MAX, QUERY_LIMIT_DEFAULT,
} from "./query.js";
export type { QuerySpec, QueryWhere, QueryTarget, QueryOrder, QueryDataMatcher, SavedView, ViewStore } from "./query.js";
export { simulatePolicy, simulationToMarkdown, assertSimulatablePolicy } from "./simulate.js";
export type { SimulateRunInput, SimulateOptions, SimulationSelection, SimulatedCall, SimulationReport, SimulationSummary, FlipKind, RunRedactionProfile } from "./simulate.js";
export {
  DEFAULT_REDACTION_PROFILE, parseRedactionProfile, redactionFingerprint,
  profileRef, redactionRecord, parseRedactionRecord, parseRedactionProfileRef,
  checkRedactionConsistency, redactWithProfile, containsSecretWithProfile,
  REDACTION_NAME_MAX, REDACTION_PATTERNS_MAX, REDACTION_PATTERN_MAX_LENGTH,
} from "./redaction.js";
export type { RedactionProfile, RedactionProfileRef, RedactionRecord } from "./redaction.js";
export { evaluatePolicy, parsePolicy, globMatch, isWriteTool, DEFAULT_POLICY, PolicyEngine, resolveArgPath, matchArg } from "./policy.js";
export { wrapFetch, detectProvider, splitSseChunks } from "./fetch.js";
export type { WrapFetchOptions } from "./fetch.js";
export { bisectRuns } from "./bisect.js";
export { parseOracleSpec, evaluateOracle, autoBisectOracle, oracleHash, oracleToMarkdown, oracleBisectToMarkdown, isToolError, isPolicyDenial } from "./oracle.js";
export type { OracleSpec, Invariant, InvariantType, InvariantResult, OracleReport, OracleVerdict, InvariantStatus, AutoBisectResult } from "./oracle.js";
export type { BisectResult } from "./bisect.js";
export { Recorder } from "./adapters.js";
export type { Interceptor } from "./adapters.js";
export {
  diffRuns, diffToMarkdown, align,
  compareRuns, comparisonToMarkdown, comparisonToText,
} from "./diff.js";
export type {
  RunDiff, DiffEntry, DriftKind, Severity,
  CompareOptions, RunComparison, RunSummary, RunRelationshipKind,
  CountComparison, ToolComparison, DurationUnavailableReason,
} from "./diff.js";
export { ReplayEngine, ReplayMissError, resumePlan, pairToolCalls } from "./replay.js";
export type { ReplayMiss, ResumePlan, PairedToolCall, FanOutGroup, FanOutRequest, ToolPairing } from "./replay.js";
export { runToOtlpTrace, exportOtlpTrace, otlpTraceId, isoToUnixNano } from "./otlp.js";
export type { OtlpTrace, OtlpSpan, OtlpSpanEvent, OtlpKeyValue, OtlpAnyValue, OtlpOptions } from "./otlp.js";
export { McpProxy } from "./proxy.js";
export type { ProxyOptions } from "./proxy.js";
export { createConsoleServer, serveConsole, consoleHtml, type ConsoleServerOptions } from "./server.js";
export { canonical, sha256, hashValue, redact, containsSecret } from "./hash.js";
export {
  generateKeyFiles, loadPrivateKey, parsePrivateKey, loadPublicKey, parsePublicKeyPem,
  keyIdForPublicKey, shortKeyId, policyHash, recordedPolicyHash,
  signRun, signBundle, attachAttestation, parseAttestation,
  verifyRunAttestation, verifyAttestationAgainstBundle, verifyBundleAttestations,
  verifyBundleIntegrity, emptyTrustStore, parseTrustStore, loadTrustStore, saveTrustStore,
  addTrustedKey, removeTrustedKey, revokeKey, resolveKeyId, isRevoked, trustStatus,
  ATTESTATION_FORMAT, TRUST_STORE_FORMAT,
} from "./attest.js";
export type {
  Attestation, AttestationPayload, AttestedReplayBundle, AttestationStatus,
  AttestationResult, VerifyAttestationOptions, SignOptions, GeneratedKeyFiles,
  TrustStore, TrustedKey, RevokedKey,
} from "./attest.js";
export type {
  LedgerEvent, EventKind, RunMeta, RunStatus, Policy, PolicyRule,
  PolicyDecisionKind, PolicyVerdict, ApprovalRequest, ReplayBundle,
  ArgMatcher, RateLimit,
} from "./types.js";
