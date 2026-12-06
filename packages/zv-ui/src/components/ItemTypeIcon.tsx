import type { ItemKind } from '@zerovault/client';
import {
  CreditCard,
  FileText,
  Globe,
  KeyRound,
  Terminal,
  UserCheck,
} from 'lucide-react';
import { ITEM_KIND_META } from '../utils/itemHelpers.js';

export function ItemTypeIcon({
  kind,
  size = 16,
}: {
  kind: ItemKind;
  size?: number;
}) {
  switch (kind) {
    case 'login':
      return <Globe size={size} />;
    case 'secure_note':
      return <FileText size={size} />;
    case 'card':
      return <CreditCard size={size} />;
    case 'identity':
      return <UserCheck size={size} />;
    case 'ssh_key':
      return <Terminal size={size} />;
    case 'api_key':
      return <KeyRound size={size} />;
  }
}

export function ItemTypeBadge({ kind }: { kind: ItemKind }) {
  return (
    <span className="zv-badge">
      <ItemTypeIcon kind={kind} size={12} />
      <span>{ITEM_KIND_META[kind].shortLabel}</span>
    </span>
  );
}
