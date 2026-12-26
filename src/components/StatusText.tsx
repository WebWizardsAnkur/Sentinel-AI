import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Clock,
  HelpCircle,
  Info,
  MinusCircle,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type {
  ComplianceStatus,
  RemediationStatus,
  RuleOutcome,
  Severity,
} from '../shared/types';

export function SeverityText({ severity }: { severity: Severity | 'Unknown' }) {
  switch (severity) {
    case 'Critical':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400 whitespace-nowrap">
          <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
          Critical
        </span>
      );
    case 'High':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400 whitespace-nowrap">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          High
        </span>
      );
    case 'Medium':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-sky-400 whitespace-nowrap">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" />
          Medium
        </span>
      );
    case 'Low':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-300 whitespace-nowrap">
          <Info className="h-3.5 w-3.5 shrink-0" />
          Low
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 whitespace-nowrap">
          <HelpCircle className="h-3.5 w-3.5 shrink-0" />
          Unknown
        </span>
      );
  }
}

export function ComplianceStatusText({ status }: { status: ComplianceStatus }) {
  switch (status) {
    case 'Compliant':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 whitespace-nowrap">
          <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
          Compliant
        </span>
      );
    case 'Non-compliant':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400 whitespace-nowrap">
          <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
          Non-compliant
        </span>
      );
    case 'Partially compliant':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400 whitespace-nowrap">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          Partially compliant
        </span>
      );
    case 'Insufficient evidence':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-300 whitespace-nowrap">
          <HelpCircle className="h-3.5 w-3.5 shrink-0" />
          Insufficient evidence
        </span>
      );
    case 'Not applicable':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 whitespace-nowrap">
          <MinusCircle className="h-3.5 w-3.5 shrink-0" />
          Not applicable
        </span>
      );
  }
}

export function OutcomeText({ outcome }: { outcome: RuleOutcome }) {
  switch (outcome) {
    case 'pass':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 whitespace-nowrap">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
          Pass
        </span>
      );
    case 'fail':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400 whitespace-nowrap">
          <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
          Fail
        </span>
      );
    case 'partial':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400 whitespace-nowrap">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          Partial
        </span>
      );
    case 'insufficient_evidence':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-300 whitespace-nowrap">
          <HelpCircle className="h-3.5 w-3.5 shrink-0" />
          Insufficient evidence
        </span>
      );
    case 'not_applicable':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 whitespace-nowrap">
          <MinusCircle className="h-3.5 w-3.5 shrink-0" />
          Out of scope
        </span>
      );
  }
}

export function RemediationStatusText({ status }: { status: RemediationStatus }) {
  switch (status) {
    case 'Open':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400 whitespace-nowrap">
          <AlertCircle className="h-3.5 w-3.5 shrink-0" />
          Open
        </span>
      );
    case 'In progress':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-300 whitespace-nowrap">
          <Clock className="h-3.5 w-3.5 shrink-0" />
          In progress
        </span>
      );
    case 'Resolved':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 whitespace-nowrap">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
          Resolved
        </span>
      );
    case 'Accepted risk':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400 whitespace-nowrap">
          <MinusCircle className="h-3.5 w-3.5 shrink-0" />
          Accepted risk
        </span>
      );
  }
}
