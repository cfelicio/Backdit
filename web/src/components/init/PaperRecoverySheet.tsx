interface PaperRecoverySheetProps {
  mnemonic: string[];
  peerId: string;
}

export function PaperRecoverySheet({ mnemonic, peerId }: PaperRecoverySheetProps) {
  if (mnemonic.length !== 24) return null;

  return (
    <div className="hidden print-only-sheet w-full max-w-3xl p-8 space-y-6">
      <div className="border-b border-black pb-4 flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-black">BACKDIT RECOVERY SHEET</h1>
          <p className="text-xs text-black mt-1">
            Keep offline in a secure location. Anyone with all 24 words can access your encrypted backups.
          </p>
        </div>
        <div className="text-right text-xs mono text-black">
          <div>Generated: {new Date().toISOString().slice(0, 10)}</div>
          <div>Words: 24 (BIP-39 EN)</div>
        </div>
      </div>

      <div className="text-xs mono text-black">
        <strong>Peer ID:</strong> {peerId}
      </div>

      <div className="grid grid-cols-4 gap-3">
        {mnemonic.map((word, slotIndex) => ({ slot: slotIndex + 1, word })).map(({ slot, word }) => (
          <div
            key={`paper-slot-${slot}`}
            className="border border-black rounded px-3 py-2 flex items-center gap-2 text-sm mono text-black"
          >
            <span className="w-6 text-right font-bold">{String(slot).padStart(2, '0')}.</span>
            <span>{word}</span>
          </div>
        ))}
      </div>

      <div className="border-t border-black pt-4 text-xs text-black space-y-2">
        <p>Notes / Storage Location: ____________________________________________________________</p>
        <p>Account Checksum Verified On: ______________________ By: ___________________________</p>
      </div>
    </div>
  );
}
