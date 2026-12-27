export { ExecutionGate, targetInScope } from './gate.js'
export { verifyReceipt, canonicalJson, sha256Json } from './receipt.js'
export type { ReceiptCheck } from './receipt.js'
export { CAPABILITY_KINDS, CAPABILITY_EVENTS } from './capabilities.js'
export type {
  CapabilityKind, CapabilityEvent, CapabilityRecord, CapabilityState, CapabilityStateName, RevocationCheck, RevocationVerifier,
} from './capabilities.js'
export { CREDENTIAL_PROVENANCE } from './types.js'
export {
  EFFECT_CLASSES, PROTECTED_RESOURCES, AUTHORITY_KINDS, DETECTOR_CLASSES,
} from './types.js'
export type {
  ActionIntent, ActionDecision, ActionOutcome, AuthorityKind, DecisionReason, DetectorClass,
  CredentialGrant, CredentialProvenance, EffectClass, ExecutionPolicy, ExecutionReceipt, FinalState, OutcomeStatus, ProtectedResource, ReceiptAnchor, ReceiptEntry,
} from './types.js'
export type {
  SupervisionPolicy, SupervisionHealth, SupervisionProbe, StopCommand, StopActuator, Violation, ViolationSeverity, StartProblem,
} from './supervision.js'
export { EGRESS_CHANNELS, classifyEgress } from './egress.js'
export type { Egress, EgressChannel, EgressPolicy, ToolManifest } from './egress.js'
export { ContinuityGate, CONTINUITY_CLASSES, DEFAULT_CONTINUITY_RULES } from './continuity.js'
export type {
  ApproverKind, CanonicalEntry, ContinuityClass, ContinuityPolicy, ContinuityProposal, ContinuityResult, ContinuityReview,
  ContinuityReviewer, ContinuityRule, ProposalStatus, ReviewBinding, ReviewerVerifier, UntrustedEntry, VerifiedReviewer,
} from './continuity.js'
export { MESSAGE_KINDS } from './authority.js'
export type { AuthorityEnvelope, ChainLink, Delegation, EnvelopeVerdict, MessageKind, SenderBinding, SenderVerifier, VerifiedSender } from './authority.js'
export { INPUT_SINKS, INTERPRETERS } from './integrity.js'
export type { InputSink, IntegrityPolicy, Interpreter, ToolIntegrityReport } from './integrity.js'
export { normalizeHostToolCall, evaluateHostToolCall } from './normalize.js'
export type {
  ToolEnvelopeKind, UntrustedShellRequest, UntrustedFileEditRequest, UntrustedMcpRequest,
  UntrustedToolRequest, McpRouteMapping, HostGrants, HostToolContext, ExecutionEvaluator,
  DecisionBinding, NormalizationResult, ReceiptReference, NormalizedDecision,
} from './normalize.js'
