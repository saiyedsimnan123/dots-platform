/**
 * Next-Generation Dots AI Platform - Timezone-Aware Cron & Recurrence Engine
 * Phase 5A: Intelligent Background Agent & Scheduling Architecture
 *
 * Zero-dependency 5-field cron parser and IANA timezone calculator built using
 * Node.js standard Intl.DateTimeFormat APIs. Handles DST gaps (spring forward)
 * without fabricating invalid local times and DST fall-back repeats safely.
 */

import { ValidationError } from '../domain/errors.ts';

export interface ParsedCronExpression {
  readonly raw: string;
  readonly normalized: string;
  readonly minutes: ReadonlySet<number>;
  readonly hours: ReadonlySet<number>;
  readonly daysOfMonth: ReadonlySet<number>;
  readonly months: ReadonlySet<number>;
  readonly daysOfWeek: ReadonlySet<number>;
  readonly domWildcard: boolean;
  readonly dowWildcard: boolean;
}

interface LocalWallClock {
  readonly year: number;
  readonly month: number;      // 1-12
  readonly day: number;        // 1-31
  readonly hour: number;       // 0-23
  readonly minute: number;     // 0-59
  readonly dayOfWeek: number;  // 0-6 (Sun=0)
}

const CRON_ALIASES: Record<string, string> = {
  '@yearly': '0 0 1 1 *',
  '@annually': '0 0 1 1 *',
  '@monthly': '0 0 1 * *',
  '@weekly': '0 0 * * 0',
  '@daily': '0 0 * * *',
  '@midnight': '0 0 * * *',
  '@hourly': '0 * * * *'
};

const MONTH_NAMES: Record<string, number> = {
  JAN: 1, FEB: 2, MAR: 3, APR: 4, MAY: 5, JUN: 6,
  JUL: 7, AUG: 8, SEP: 9, OCT: 10, NOV: 11, DEC: 12
};

const DOW_NAMES: Record<string, number> = {
  SUN: 0, MON: 1, TUE: 2, WED: 3, THU: 4, FRI: 5, SAT: 6
};

const WEEKDAY_MAP: Record<string, number> = {
  Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6
};

const FORMATTER_CACHE = new Map<string, Intl.DateTimeFormat>();

function getTimezoneFormatter(timezone: string): Intl.DateTimeFormat {
  let fmt = FORMATTER_CACHE.get(timezone);
  if (!fmt) {
    fmt = new Intl.DateTimeFormat('en-US', {
      timeZone: timezone,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      weekday: 'short',
      hour: '2-digit',
      minute: '2-digit',
      hourCycle: 'h23'
    });
    FORMATTER_CACHE.set(timezone, fmt);
  }
  return fmt;
}

/**
 * Validates an IANA timezone string (or 'UTC'). Throws ValidationError if unsupported.
 */
export function validateTimezone(timezone: unknown): string {
  if (typeof timezone !== 'string' || timezone.trim() === '') {
    throw new ValidationError('timezone must be a non-empty valid IANA timezone string.');
  }
  const trimmed = timezone.trim();
  try {
    getTimezoneFormatter(trimmed).format(new Date(0));
  } catch {
    throw new ValidationError(`Unsupported or invalid IANA timezone '${trimmed}'.`);
  }
  return trimmed;
}

function parseFieldToken(
  token: string,
  min: number,
  max: number,
  names: Record<string, number>,
  normalizeZeroSeven: boolean
): number {
  const upper = token.trim().toUpperCase();
  if (upper in names) {
    return names[upper]!;
  }
  if (!/^\d+$/.test(upper)) {
    throw new ValidationError(`Invalid cron field token '${token}'.`);
  }
  let value = Number(upper);
  if (normalizeZeroSeven && value === 7) {
    value = 0;
  }
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new ValidationError(`Cron value '${token}' out of range [${min}..${max}].`);
  }
  return value;
}

function parseCronField(
  field: string,
  min: number,
  max: number,
  names: Record<string, number>,
  normalizeZeroSeven: boolean
): { values: ReadonlySet<number>; isWildcard: boolean } {
  const trimmed = field.trim();
  if (!trimmed) {
    throw new ValidationError('Cron field must not be empty.');
  }

  const isWildcard = trimmed === '*';
  const result = new Set<number>();

  for (const part of trimmed.split(',')) {
    const slashSplit = part.split('/');
    if (slashSplit.length > 2) {
      throw new ValidationError(`Invalid cron step syntax '${part}'.`);
    }

    const rangePart = slashSplit[0]!;
    const stepStr = slashSplit[1];
    let step = 1;
    if (stepStr !== undefined) {
      if (!/^\d+$/.test(stepStr) || Number(stepStr) <= 0) {
        throw new ValidationError(`Invalid cron step '${stepStr}' in '${part}'.`);
      }
      step = Number(stepStr);
    }

    if (rangePart === '*') {
      for (let v = min; v <= max; v += step) {
        result.add(normalizeZeroSeven && v === 7 ? 0 : v);
      }
      continue;
    }

    if (rangePart.includes('-')) {
      const bounds = rangePart.split('-');
      if (bounds.length !== 2) {
        throw new ValidationError(`Invalid cron range '${rangePart}'.`);
      }
      const start = parseFieldToken(bounds[0]!, min, max, names, false);
      const end = parseFieldToken(bounds[1]!, min, max, names, false);
      if (start > end) {
        throw new ValidationError(`Cron range start (${start}) exceeds end (${end}) in '${part}'.`);
      }
      const ceiling = normalizeZeroSeven ? 7 : max;
      if (end > ceiling || start < min) {
        throw new ValidationError(`Cron range '${part}' out of bounds.`);
      }
      for (let v = start; v <= end; v += step) {
        result.add(normalizeZeroSeven && v === 7 ? 0 : v);
      }
      continue;
    }

    if (stepStr !== undefined) {
      const start = parseFieldToken(rangePart, min, max, names, false);
      for (let v = start; v <= max; v += step) {
        result.add(normalizeZeroSeven && v === 7 ? 0 : v);
      }
      continue;
    }

    result.add(parseFieldToken(rangePart, min, max, names, normalizeZeroSeven));
  }

  if (result.size === 0) {
    throw new ValidationError(`Cron field '${field}' matched no valid values.`);
  }

  return { values: result, isWildcard };
}

/**
 * Parses and validates a 5-field standard cron expression (minute hour dom month dow) or preset alias.
 */
export function parseCronExpression(rawExpr: unknown): ParsedCronExpression {
  if (typeof rawExpr !== 'string' || rawExpr.trim() === '') {
    throw new ValidationError('cronExpression must be a non-empty 5-field cron string.');
  }

  const trimmed = rawExpr.trim();
  const expanded = CRON_ALIASES[trimmed.toLowerCase()] ?? trimmed;
  const parts = expanded.split(/\s+/);
  if (parts.length !== 5) {
    throw new ValidationError(
      `Invalid cronExpression '${trimmed}': expected 5 fields (minute hour day-of-month month day-of-week).`
    );
  }

  const minute = parseCronField(parts[0]!, 0, 59, {}, false);
  const hour = parseCronField(parts[1]!, 0, 23, {}, false);
  const dom = parseCronField(parts[2]!, 1, 31, {}, false);
  const month = parseCronField(parts[3]!, 1, 12, MONTH_NAMES, false);
  const dow = parseCronField(parts[4]!, 0, 7, DOW_NAMES, true);

  return {
    raw: trimmed,
    normalized: parts.join(' '),
    minutes: minute.values,
    hours: hour.values,
    daysOfMonth: dom.values,
    months: month.values,
    daysOfWeek: dow.values,
    domWildcard: dom.isWildcard,
    dowWildcard: dow.isWildcard
  };
}

export function getWallClockInTimezone(date: Date, timezone: string): LocalWallClock {
  const fmt = getTimezoneFormatter(timezone);
  const parts = fmt.formatToParts(date);
  let year = 0;
  let month = 0;
  let day = 0;
  let hour = 0;
  let minute = 0;
  let dayOfWeek = 0;

  for (const part of parts) {
    if (part.type === 'year') year = Number(part.value);
    else if (part.type === 'month') month = Number(part.value);
    else if (part.type === 'day') day = Number(part.value);
    else if (part.type === 'hour') hour = Number(part.value) % 24;
    else if (part.type === 'minute') minute = Number(part.value);
    else if (part.type === 'weekday') dayOfWeek = WEEKDAY_MAP[part.value] ?? 0;
  }

  return { year, month, day, hour, minute, dayOfWeek };
}

function matchesCron(parsed: ParsedCronExpression, wc: LocalWallClock): boolean {
  if (!parsed.months.has(wc.month)) {
    return false;
  }

  const domMatch = parsed.daysOfMonth.has(wc.day);
  const dowMatch = parsed.daysOfWeek.has(wc.dayOfWeek);
  // Standard Vixie cron semantics: when both dom and dow are restricted (non-*), either match triggers;
  // otherwise both wildcards / restricted field must match.
  const dayMatches =
    !parsed.domWildcard && !parsed.dowWildcard
      ? (domMatch || dowMatch)
      : (domMatch && dowMatch);

  if (!dayMatches) {
    return false;
  }
  return parsed.hours.has(wc.hour) && parsed.minutes.has(wc.minute);
}

/**
 * Finds the strictly next UTC Date strictly after `afterDate` matching `cronExpression`
 * in the specified IANA `timezone`.
 *
 * Uses smart coarse stepping (hour jumps when hour doesn't match, day jumps when date doesn't match)
 * while stepping conservatively at 1-minute resolution around matching hours/days so DST transitions
 * are handled accurately without missing or fabricating wall times.
 */
export function computeNextCronRun(
  cronExpression: string | ParsedCronExpression,
  afterDate: Date,
  timezone: string = 'UTC'
): Date {
  const tz = validateTimezone(timezone);
  const parsed = typeof cronExpression === 'string'
    ? parseCronExpression(cronExpression)
    : cronExpression;

  // Start from the next whole minute boundary strictly after afterDate
  const startMs = Math.floor(afterDate.getTime() / 60_000) * 60_000 + 60_000;
  // Bound search to ~4 years (handles leap day Feb 29 schedules)
  const maxIterations = 4 * 366 * 24 * 60;
  let cursorMs = startMs;
  let steps = 0;

  while (steps < maxIterations) {
    const candidate = new Date(cursorMs);
    const wc = getWallClockInTimezone(candidate, tz);

    if (!parsed.months.has(wc.month)) {
      // Jump by 23h safely (avoid skipping days around DST) or 1h if day unknown
      cursorMs += 60 * 60_000;
      steps += 60;
      continue;
    }

    const domMatch = parsed.daysOfMonth.has(wc.day);
    const dowMatch = parsed.daysOfWeek.has(wc.dayOfWeek);
    const dayMatches =
      !parsed.domWildcard && !parsed.dowWildcard
        ? (domMatch || dowMatch)
        : (domMatch && dowMatch);

    if (!dayMatches) {
      // Jump closer to next hour/day without overshooting midnight DST shifts
      const minsLeftInDayGuess = (23 - wc.hour) * 60 + (60 - wc.minute);
      const jumpMins = Math.max(1, Math.min(minsLeftInDayGuess, 12 * 60));
      cursorMs += jumpMins * 60_000;
      steps += jumpMins;
      continue;
    }

    if (!parsed.hours.has(wc.hour)) {
      // Step by up to remaining minutes in this hour (bounded for DST)
      const jumpMins = Math.max(1, 60 - wc.minute);
      cursorMs += jumpMins * 60_000;
      steps += jumpMins;
      continue;
    }

    if (matchesCron(parsed, wc)) {
      return candidate;
    }

    cursorMs += 60_000;
    steps += 1;
  }

  throw new ValidationError(
    `Cron expression '${parsed.raw}' in timezone '${tz}' did not produce a future execution within 4 years.`
  );
}

/**
 * Computes missed cron slots starting from `firstDue` up to `now` (inclusive),
 * plus the next slot strictly after `now`.
 */
export function evaluateCronWindow(
  cronExpression: string | ParsedCronExpression,
  firstDue: Date,
  now: Date,
  timezone: string = 'UTC',
  maxSlots: number = 1000
): {
  readonly missedCount: number;
  readonly latestDueSlot: Date;
  readonly nextFutureSlot: Date;
} {
  const tz = validateTimezone(timezone);
  const parsed = typeof cronExpression === 'string'
    ? parseCronExpression(cronExpression)
    : cronExpression;

  let latestDue = firstDue;
  let missedCount = 0;
  let cursor = firstDue;

  while (missedCount < maxSlots) {
    const next = computeNextCronRun(parsed, cursor, tz);
    if (next.getTime() > now.getTime()) {
      return {
        missedCount,
        latestDueSlot: latestDue,
        nextFutureSlot: next
      };
    }
    missedCount += 1;
    latestDue = next;
    cursor = next;
  }

  // Fallback if backlog exceeds maxSlots: jump cleanly past now
  const nextFutureSlot = computeNextCronRun(parsed, now, tz);
  return {
    missedCount,
    latestDueSlot: now,
    nextFutureSlot
  };
}
