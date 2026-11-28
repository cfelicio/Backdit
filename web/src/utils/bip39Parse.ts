// @ts-expect-error - CommonJS runtime module import
import bip39ParseCjs from './bip39Parse.cjs';

export type SlotValidationStatus = 'empty' | 'valid' | 'invalid';

export interface MnemonicValidationSummary {
  statuses: SlotValidationStatus[];
  filledCount: number;
  validCount: number;
  invalidIndices: number[];
  isCompleteAndValid: boolean;
}

export const parseMnemonicPaste: (rawText: string) => string[] =
  bip39ParseCjs.parseMnemonicPaste;

export const isValidBip39Word: (word: string) => boolean =
  bip39ParseCjs.isValidBip39Word;

export const suggestBip39Words: (prefix: string, limit?: number) => string[] =
  bip39ParseCjs.suggestBip39Words;

export const validateMnemonicSlots: (words: string[]) => MnemonicValidationSummary =
  bip39ParseCjs.validateMnemonicSlots;
