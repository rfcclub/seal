export { ExecutionGate, targetInScope } from './gate.js'
export { verifyReceipt, canonicalJson, sha256Json } from './receipt.js'
export type { ReceiptCheck } from './receipt.js'
export {
  EFFECT_CLASSES, PROTECTED_RESOURCES, AUTHORITY_KINDS, DETECTOR_CLASSES,
} from './types.js'
export type {
  ActionIntent, ActionDecision, ActionOutcome, AuthorityKind, DecisionReason, DetectorClass,
  EffectClass, ExecutionPolicy, ExecutionReceipt, FinalState, OutcomeStatus, ProtectedResource, ReceiptAnchor, ReceiptEntry,
} from './types.js'
