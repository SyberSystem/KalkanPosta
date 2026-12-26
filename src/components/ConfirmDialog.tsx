import { AlertTriangle, X } from 'lucide-react';

export interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  items?: string[];
  confirmLabel: string;
  cancelLabel?: string;
  variant?: 'danger' | 'warning' | 'primary';
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmDialog({
  open,
  title,
  description,
  items,
  confirmLabel,
  cancelLabel = 'İptal',
  variant = 'danger',
  busy = false,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  if (!open) return null;

  const confirmStyle =
    variant === 'danger'
      ? 'bg-red-600 hover:bg-red-700 text-white focus-visible:ring-red-600'
      : variant === 'warning'
      ? 'bg-amber-600 hover:bg-amber-700 text-white focus-visible:ring-amber-600'
      : 'bg-blue-700 hover:bg-blue-800 text-white focus-visible:ring-blue-700';

  const iconStyle =
    variant === 'danger'
      ? 'text-red-600'
      : variant === 'warning'
      ? 'text-amber-600'
      : 'text-blue-700';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/50 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
    >
      <div className="w-full max-w-md bg-white border border-slate-200 rounded-xl shadow-xl overflow-hidden">
        <div className="flex items-start justify-between gap-4 px-6 pt-6 pb-3">
          <div className="flex items-center gap-3 min-w-0">
            <AlertTriangle className={`w-5 h-5 shrink-0 ${iconStyle}`} />
            <h2
              id="confirm-dialog-title"
              className="text-base font-semibold text-slate-900 leading-snug"
            >
              {title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onCancel}
            disabled={busy}
            aria-label="Kapat"
            className="p-1 text-slate-400 hover:text-slate-700 rounded-md transition-colors cursor-pointer disabled:opacity-50"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="px-6 pb-5">
          <p className="text-sm text-slate-600 leading-relaxed">{description}</p>

          {items && items.length > 0 && (
            <ul className="mt-4 max-h-40 overflow-y-auto border border-slate-200 rounded-lg divide-y divide-slate-100 bg-slate-50">
              {items.map((item, idx) => (
                <li
                  key={`${item}-${idx}`}
                  className="px-3 py-2 text-xs text-slate-700 truncate font-medium"
                  title={item}
                >
                  {item}
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="flex items-center justify-end gap-3 px-6 py-4 bg-slate-50 border-t border-slate-200">
          <button
            type="button"
            onClick={onCancel}
            disabled={busy}
            className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50"
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={busy}
            className={`px-4 py-2 text-sm font-semibold rounded-lg transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 cursor-pointer whitespace-nowrap disabled:opacity-60 ${confirmStyle}`}
          >
            {busy ? 'İşleniyor...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
