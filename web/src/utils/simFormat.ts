import type { SIMSubscription } from '../types/domain';

/**
 * Returns active SIMs sorted by physical slot index; falls back to all SIMs
 * ONLY when zero SIMs are reported active.
 */
export function getSelectableSims(sims: SIMSubscription[]): SIMSubscription[] {
  const active = sims
    .filter((s) => s.isActive)
    .sort((a, b) => {
      const aSlot = a.slotIndex >= 0 ? a.slotIndex : 999;
      const bSlot = b.slotIndex >= 0 ? b.slotIndex : 999;
      return aSlot - bSlot || a.subId - b.subId;
    });
  return active.length > 0 ? active : sims;
}

/**
 * Picks preferredSubId only when it exists in the selectable (active) SIM list;
 * otherwise defaults to the first selectable SIM.
 */
export function resolvePreferredActiveSubId(
  sims: SIMSubscription[],
  preferredSubId?: number
): number | '' {
  const selectable = getSelectableSims(sims);
  if (selectable.length === 0) return '';
  if (
    preferredSubId !== undefined &&
    selectable.some((s) => s.subId === preferredSubId)
  ) {
    return preferredSubId;
  }
  return selectable[0].subId;
}

/**
 * Formats a SIM subscription label without ever rendering "SIM 0:" for slotIndex < 0.
 */
export function formatSimLabel(
  sim: SIMSubscription,
  inactivePrefix: string,
  includeSubId = true
): string {
  const name = sim.displayName || sim.carrierName || `#${sim.subId}`;
  if (sim.slotIndex >= 0) {
    return includeSubId
      ? `SIM ${sim.slotIndex + 1}: ${name} (#${sim.subId})`
      : `SIM ${sim.slotIndex + 1}: ${name}`;
  }
  return `${inactivePrefix}: ${name} (#${sim.subId})`;
}
