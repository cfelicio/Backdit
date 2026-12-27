import { BIP39_ENGLISH_WORDS, BIP39_WORD_SET } from './bip39Wordlist.ts';

export type SlotValidationStatus = 'empty' | 'valid' | 'invalid';

export interface MnemonicValidationSummary {
  statuses: SlotValidationStatus[];
  filledCount: number;
  validCount: number;
  invalidIndices: number[];
  isCompleteAndValid: boolean;
}

/**
 * Parses arbitrary clipboard mnemonic text into clean lowercase words.
 * Supports:
 * - space/tab/newline separated words
 * - numbered entries ("1. abandon 2) ability", "#03: able", "1 - about")
 * - comma or semicolon delimiters
 */
export function parseMnemonicPaste(rawText: string): string[] {
  if (typeof rawText !== 'string') return [];
  const normalized = rawText
    .replace(/[\r\n,;|\t]+/g, ' ')
    // Remove leading/inline index prefixes like "1." "02)" "#3:" "4-"
    .replace(/(?:^|\s)#?\d{1,2}\s*[.):\-]\s*/g, ' ')
    .trim();
  if (!normalized) return [];
  return normalized
    .split(/\s+/)
    .map((token) => token.trim().toLowerCase().replace(/^[^a-z]+|[^a-z]+$/g, ''))
    .filter((token) => token.length > 0);
}

export function isValidBip39Word(word: string): boolean {
  if (typeof word !== 'string') return false;
  const clean = word.trim().toLowerCase();
  if (!clean) return false;
  return BIP39_WORD_SET.has(clean);
}

export function suggestBip39Words(prefix: string, limit = 5): string[] {
  if (typeof prefix !== 'string') return [];
  const clean = prefix.trim().toLowerCase();
  if (clean.length < 2) return [];
  const matches: string[] = [];
  for (let i = 0; i < BIP39_ENGLISH_WORDS.length; i += 1) {
    if (BIP39_ENGLISH_WORDS[i].startsWith(clean)) {
      matches.push(BIP39_ENGLISH_WORDS[i]);
      if (matches.length >= limit) break;
    }
  }
  return matches;
}

export function validateMnemonicSlots(words: string[]): MnemonicValidationSummary {
  const slots = Array.isArray(words) ? words : [];
  const statuses: SlotValidationStatus[] = [];
  const invalidIndices: number[] = [];
  let filledCount = 0;
  let validCount = 0;

  for (let i = 0; i < 24; i += 1) {
    const clean = typeof slots[i] === 'string' ? slots[i].trim().toLowerCase() : '';
    if (!clean) {
      statuses.push('empty');
    } else {
      filledCount += 1;
      if (BIP39_WORD_SET.has(clean)) {
        statuses.push('valid');
        validCount += 1;
      } else {
        statuses.push('invalid');
        invalidIndices.push(i);
      }
    }
  }

  return {
    statuses,
    filledCount,
    validCount,
    invalidIndices,
    isCompleteAndValid: filledCount === 24 && invalidIndices.length === 0,
  };
}
