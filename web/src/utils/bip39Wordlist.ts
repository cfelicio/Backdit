// @ts-expect-error - CommonJS runtime module import
import wordlistCjs from './bip39Wordlist.cjs';

export const BIP39_ENGLISH_WORDS: readonly string[] = wordlistCjs.BIP39_ENGLISH_WORDS;
export const BIP39_WORD_SET: ReadonlySet<string> = wordlistCjs.BIP39_WORD_SET;
